"""Firmas de anillo enlazables LSAG (Liu, Wei, Wong 2004) sobre secp256k1.

Por qué LSAG y no AOS: en una votación no basta con ocultar al firmante;
hay que impedir que la misma persona vote dos veces. LSAG añade la *imagen
de clave* I = x · H_p(P), determinista para cada votante: dos votos del mismo
votante tienen la misma I (se detecta el doble voto) pero I no revela cuál
de las claves del anillo la produjo.

Mejora respecto del esquema de clase: H_p incluye un *contexto* (el id de
la elección). Así la imagen de clave es distinta en cada elección y no se
pueden enlazar los votos de una misma persona entre elecciones diferentes.

Firma:   σ = (c0; s0, …, s_{n-1}; I)
Verif.:  L_i = s_i·G + c_i·P_i,  R_i = s_i·H_p(P_i) + c_i·I,
         c_{i+1} = H_s(anillo ‖ m ‖ I ‖ L_i ‖ R_i);  válida si c_n = c0.
"""
from .ec import (N, G, InvalidPoint, double_mult, encode_point, hash_to_point,
                 hash_to_scalar, point_from_hex, point_hex, random_scalar,
                 scalar_mult)

TAG_RING = "VotoChain/LSAG/challenge/v1"
TAG_HP = "VotoChain/LSAG/key-image/v1"

MIN_RING = 2
MAX_RING = 64


class RingSignatureError(ValueError):
    pass


def canonical_ring(pubkeys_hex):
    """Orden canónico (lexicográfico) y sin duplicados: firmante y verificador
    deben usar exactamente la misma lista."""
    ring = sorted(set(pubkeys_hex))
    if len(ring) != len(pubkeys_hex):
        raise RingSignatureError("el anillo contiene claves repetidas")
    return ring


def _ring_bytes(ring_points):
    return b"".join(encode_point(p) for p in ring_points)


def _hp(context: bytes, pub):
    return hash_to_point(TAG_HP, context, encode_point(pub))


def key_image(secret: int, context: bytes) -> str:
    pub = scalar_mult(secret)
    return point_hex(scalar_mult(secret, _hp(context, pub)))


def _parse_ring(ring_hex):
    if not (MIN_RING <= len(ring_hex) <= MAX_RING):
        raise RingSignatureError(f"el anillo debe tener entre {MIN_RING} y {MAX_RING} miembros")
    if list(ring_hex) != sorted(set(ring_hex)):
        raise RingSignatureError("el anillo no está en orden canónico o tiene duplicados")
    try:
        return [point_from_hex(h) for h in ring_hex]
    except InvalidPoint as e:
        raise RingSignatureError(f"clave pública inválida en el anillo: {e}") from e


def sign(message: bytes, ring_hex, secret: int, context: bytes) -> dict:
    """Firma `message` en nombre del anillo `ring_hex` (lista canónica)."""
    ring = _parse_ring(ring_hex)
    n = len(ring)
    my_pub = scalar_mult(secret)
    try:
        pi = ring.index(my_pub)
    except ValueError:
        raise RingSignatureError("la clave del firmante no pertenece al anillo") from None

    ring_b = _ring_bytes(ring)
    hps = [_hp(context, p) for p in ring]
    I = scalar_mult(secret, hps[pi])
    I_b = encode_point(I)

    def challenge(L, R):
        return hash_to_scalar(TAG_RING, context, ring_b, message, I_b,
                              encode_point(L), encode_point(R))

    c = [0] * n
    s = [0] * n
    alpha = random_scalar()
    c[(pi + 1) % n] = challenge(scalar_mult(alpha), scalar_mult(alpha, hps[pi]))

    i = (pi + 1) % n
    while i != pi:                       # simular a los demás miembros
        s[i] = random_scalar()
        L = double_mult(s[i], G, c[i], ring[i])
        R = double_mult(s[i], hps[i], c[i], I)
        c[(i + 1) % n] = challenge(L, R)
        i = (i + 1) % n

    s[pi] = (alpha - c[pi] * secret) % N  # cerrar el anillo con la clave secreta
    return {"c0": format(c[0], "064x"), "s": [format(x, "064x") for x in s],
            "key_image": point_hex(I)}


def verify(message: bytes, ring_hex, sig: dict, context: bytes) -> bool:
    """Recorre el anillo; la firma es válida si la vuelta regresa a c0."""
    try:
        ring = _parse_ring(ring_hex)
        n = len(ring)
        s_hex = sig["s"]
        if len(s_hex) != n:
            return False
        c0 = int(sig["c0"], 16)
        s = [int(x, 16) for x in s_hex]
        # escalares canónicos: rechazar >= N evita firmas maleables
        if not (0 <= c0 < N) or any(not (0 <= x < N) for x in s):
            return False
        if len(sig["c0"]) != 64 or any(len(x) != 64 for x in s_hex):
            return False
        I = point_from_hex(sig["key_image"])
    except (KeyError, TypeError, ValueError):
        return False

    ring_b = _ring_bytes(ring)
    I_b = encode_point(I)
    c = c0
    for i in range(n):
        hp = _hp(context, ring[i])
        L = double_mult(s[i], G, c, ring[i])
        R = double_mult(s[i], hp, c, I)
        if L is None or R is None:
            return False
        c = hash_to_scalar(TAG_RING, context, ring_b, message, I_b,
                           encode_point(L), encode_point(R))
    return c == c0


def linked(sig_a: dict, sig_b: dict) -> bool:
    """Dos firmas (ya verificadas, mismo contexto) son del mismo firmante si
    comparten imagen de clave."""
    return sig_a["key_image"] == sig_b["key_image"]
