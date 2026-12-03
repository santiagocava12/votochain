"""Transacciones de VotoChain.

Formato general:   {"type": T, "body": {...}, "auth": {...}}
Identificador:     txid = SHA256(canonical({"type", "body"}))
La autenticación (`auth`) queda fuera del txid, así una firma re-codificada
no cambia la identidad de la transacción (anti-maleabilidad).

Tipos:
  ELECTION_CREATE  la autoridad (identificada, ECDSA) publica la elección,
                   sus opciones y el padrón: las claves públicas de voto,
                   que forman el anillo.
  VOTE             un votante emite su voto firmado con LSAG: se sabe que
                   es alguien del padrón, no quién. La imagen de clave
                   impide votar dos veces.
  ELECTION_CLOSE   la misma autoridad cierra la elección; desde ese
                   bloque ya no se aceptan votos y se publica el resultado.
"""
import re
import secrets
import time

from . import lsag, signatures
from .ec import InvalidPoint, point_from_hex
from .hashing import canonical, sha256_hex

ELECTION_CREATE = "ELECTION_CREATE"
ELECTION_CLOSE = "ELECTION_CLOSE"
VOTE = "VOTE"
TYPES = (ELECTION_CREATE, ELECTION_CLOSE, VOTE)

MAX_TX_BYTES = 24_000
HEX64 = re.compile(r"^[0-9a-f]{64}$")
PUB_RE = re.compile(r"^0[23][0-9a-f]{64}$")


class TxInvalid(ValueError):
    pass


def txid(tx: dict) -> str:
    return sha256_hex(canonical({"type": tx["type"], "body": tx["body"]}))


def signing_bytes(tx_type: str, body: dict) -> bytes:
    return canonical({"type": tx_type, "body": body, "chain": "VotoChain/v1"})


# ------------------------------------------------------------------ creación
def make_election(sign_secret: int, title: str, options, voters, description: str = "") -> dict:
    body = {
        "title": title.strip(),
        "description": description.strip(),
        "options": [o.strip() for o in options],
        "voters": lsag.canonical_ring(voters),
        "authority": signatures.public_key_hex(sign_secret),
        "created_at": int(time.time() * 1000),
        "nonce": secrets.token_hex(8),
    }
    tx = {"type": ELECTION_CREATE, "body": body}
    tx["auth"] = {"sig": signatures.sign(sign_secret, signing_bytes(ELECTION_CREATE, body))}
    check_stateless(tx)
    return tx


def make_close(sign_secret: int, election_id: str) -> dict:
    body = {"election_id": election_id,
            "authority": signatures.public_key_hex(sign_secret),
            "closed_at": int(time.time() * 1000),
            "nonce": secrets.token_hex(8)}
    tx = {"type": ELECTION_CLOSE, "body": body}
    tx["auth"] = {"sig": signatures.sign(sign_secret, signing_bytes(ELECTION_CLOSE, body))}
    check_stateless(tx)
    return tx


def make_vote(vote_secret: int, election_id: str, ring, choice: int) -> dict:
    ctx = bytes.fromhex(election_id)
    body = {"election_id": election_id, "choice": int(choice),
            "key_image": lsag.key_image(vote_secret, ctx)}
    sig = lsag.sign(signing_bytes(VOTE, body), ring, vote_secret, ctx)
    tx = {"type": VOTE, "body": body, "auth": {"c0": sig["c0"], "s": sig["s"]}}
    check_stateless(tx)
    return tx


# ------------------------------------------------------- verificación sin estado
def _req_str(d, key, lo, hi):
    v = d.get(key)
    if not isinstance(v, str) or not (lo <= len(v) <= hi):
        raise TxInvalid(f"campo '{key}' inválido (texto de {lo} a {hi} caracteres)")
    return v


def check_stateless(tx: dict) -> None:
    """Formato, límites y firmas que no dependen del estado de la cadena."""
    if not isinstance(tx, dict) or set(tx) != {"type", "body", "auth"}:
        raise TxInvalid("estructura de transacción inválida")
    if tx["type"] not in TYPES:
        raise TxInvalid(f"tipo desconocido: {tx['type']!r}")
    body, auth = tx["body"], tx["auth"]
    if not isinstance(body, dict) or not isinstance(auth, dict):
        raise TxInvalid("body/auth deben ser objetos")
    if len(canonical(tx)) > MAX_TX_BYTES:
        raise TxInvalid("transacción demasiado grande")

    t = tx["type"]
    if t == ELECTION_CREATE:
        if set(body) != {"title", "description", "options", "voters", "authority",
                         "created_at", "nonce"}:
            raise TxInvalid("campos de ELECTION_CREATE inválidos")
        _req_str(body, "title", 1, 120)
        _req_str(body, "description", 0, 500)
        opts = body["options"]
        if not isinstance(opts, list) or not (2 <= len(opts) <= 10):
            raise TxInvalid("se requieren entre 2 y 10 opciones")
        if any(not isinstance(o, str) or not (1 <= len(o) <= 60) for o in opts):
            raise TxInvalid("cada opción debe tener de 1 a 60 caracteres")
        if len(set(opts)) != len(opts):
            raise TxInvalid("opciones repetidas")
        voters = body["voters"]
        if not isinstance(voters, list) or not (lsag.MIN_RING <= len(voters) <= lsag.MAX_RING):
            raise TxInvalid(f"el padrón debe tener entre {lsag.MIN_RING} y {lsag.MAX_RING} votantes")
        if voters != sorted(set(voters)):
            raise TxInvalid("el padrón debe estar en orden canónico y sin duplicados")
        for v in voters:
            if not isinstance(v, str) or not PUB_RE.match(v):
                raise TxInvalid("clave pública de votante mal formada")
            try:
                point_from_hex(v)
            except InvalidPoint:
                raise TxInvalid("clave pública de votante fuera de la curva") from None
        if not _is_uint(body["created_at"]) or not isinstance(body["nonce"], str):
            raise TxInvalid("created_at/nonce inválidos")
        _check_ecdsa(tx)

    elif t == ELECTION_CLOSE:
        if set(body) != {"election_id", "authority", "closed_at", "nonce"}:
            raise TxInvalid("campos de ELECTION_CLOSE inválidos")
        if not isinstance(body["election_id"], str) or not HEX64.match(body["election_id"]):
            raise TxInvalid("election_id inválido")
        if not _is_uint(body["closed_at"]) or not isinstance(body["nonce"], str):
            raise TxInvalid("closed_at/nonce inválidos")
        _check_ecdsa(tx)

    elif t == VOTE:
        if set(body) != {"election_id", "choice", "key_image"}:
            raise TxInvalid("campos de VOTE inválidos")
        if not isinstance(body["election_id"], str) or not HEX64.match(body["election_id"]):
            raise TxInvalid("election_id inválido")
        if not isinstance(body["choice"], int) or isinstance(body["choice"], bool):
            raise TxInvalid("choice debe ser entero")
        if not isinstance(body["key_image"], str) or not PUB_RE.match(body["key_image"]):
            raise TxInvalid("imagen de clave mal formada")
        if set(auth) != {"c0", "s"} or not isinstance(auth["s"], list):
            raise TxInvalid("firma de anillo mal formada")
        # la firma de anillo se verifica con estado: el anillo es el padrón


def _is_uint(v) -> bool:
    """Entero no negativo y NO booleano (en Python, True es un int)."""
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _check_ecdsa(tx):
    body, auth = tx["body"], tx["auth"]
    if set(auth) != {"sig"} or not isinstance(auth["sig"], str):
        raise TxInvalid("firma ECDSA mal formada")
    if not isinstance(body["authority"], str) or not PUB_RE.match(body["authority"]):
        raise TxInvalid("clave de autoridad mal formada")
    if not signatures.verify(body["authority"], signing_bytes(tx["type"], body), auth["sig"]):
        raise TxInvalid("firma ECDSA de la autoridad inválida")


def verify_vote_signature(tx: dict, ring) -> bool:
    body = tx["body"]
    sig = {"c0": tx["auth"]["c0"], "s": tx["auth"]["s"], "key_image": body["key_image"]}
    return lsag.verify(signing_bytes(VOTE, body), ring, sig, bytes.fromhex(body["election_id"]))
