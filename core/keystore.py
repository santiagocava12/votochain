"""Salvaguarda de claves privadas: almacén cifrado derivado de contraseña.

Cada billetera guarda DOS claves secretas:
    sign  -- ECDSA (actuar como autoridad electoral, con identidad)
    vote  -- clave para firmas de anillo (votar de forma anónima)

Se cifran juntas con AES-256-GCM usando una clave derivada de la contraseña
con scrypt (función costosa en memoria y CPU: frena ataques de diccionario).
Las claves públicas y la dirección van como "datos asociados" (AAD): si
alguien altera el archivo, el descifrado falla. La clave privada nunca se
escribe en texto plano ni aparece en el código.
"""
import json
import os
import re
import secrets
import threading

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import signatures
from .ec import N, point_hex, random_scalar, scalar_mult
from .hashing import canonical

SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
MIN_PASSWORD = 8
NAME_RE = re.compile(r"^[A-Za-z0-9_\-]{1,32}$")


class KeystoreError(Exception):
    pass


class WrongPassword(KeystoreError):
    pass


class Secrets:
    """Claves descifradas; vive solo en memoria durante una operación."""
    __slots__ = ("sign", "vote")

    def __init__(self, sign: int, vote: int):
        self.sign = sign
        self.vote = vote

    def __repr__(self):  # nunca imprimir secretos por accidente
        return "Secrets(<oculto>)"


def public_info(sec: Secrets) -> dict:
    sign_pub = signatures.public_key_hex(sec.sign)
    return {"address": signatures.address_of(sign_pub),
            "sign_pub": sign_pub,
            "vote_pub": point_hex(scalar_mult(sec.vote))}


def _derive_key(password: str, salt: bytes, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(password.encode("utf-8"))


def encrypt_secrets(name: str, password: str, sec: Secrets) -> dict:
    if len(password) < MIN_PASSWORD:
        raise KeystoreError(f"la contraseña debe tener al menos {MIN_PASSWORD} caracteres")
    info = public_info(sec)
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = _derive_key(password, salt)
    plaintext = canonical({"sign": format(sec.sign, "064x"), "vote": format(sec.vote, "064x")})
    meta = {"version": 1, "name": name, **info}
    ct = AESGCM(key).encrypt(nonce, plaintext, canonical(meta))
    return {**meta,
            "kdf": {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
                    "salt": salt.hex()},
            "cipher": {"name": "aes-256-gcm", "nonce": nonce.hex(), "ct": ct.hex()}}


def _check_params(kdf: dict, cip: dict) -> None:
    """Los parámetros del KDF vienen del archivo, que un atacante puede editar:
    un N enorme agotaría la memoria (DoS) y uno pequeño debilitaría la clave."""
    n = kdf.get("n")
    if kdf.get("name") != "scrypt" or not isinstance(n, int) or n & (n - 1)             or not (2 ** 14 <= n <= 2 ** 20) or kdf.get("r") != 8 or kdf.get("p") not in (1, 2):
        raise KeystoreError("parámetros de scrypt fuera de los límites permitidos")
    if len(bytes.fromhex(kdf["salt"])) != 16:
        raise KeystoreError("sal inválida")
    if cip.get("name") != "aes-256-gcm" or len(bytes.fromhex(cip["nonce"])) != 12:
        raise KeystoreError("parámetros de cifrado inválidos")


def decrypt_secrets(doc: dict, password: str) -> Secrets:
    try:
        meta = {k: doc[k] for k in ("version", "name", "address", "sign_pub", "vote_pub")}
        kdf, cip = doc["kdf"], doc["cipher"]
        _check_params(kdf, cip)
        key = _derive_key(password, bytes.fromhex(kdf["salt"]), kdf["n"], kdf["r"], kdf["p"])
        pt = AESGCM(key).decrypt(bytes.fromhex(cip["nonce"]), bytes.fromhex(cip["ct"]),
                                 canonical(meta))
    except InvalidTag:
        raise WrongPassword("contraseña incorrecta o archivo alterado") from None
    except (KeyError, ValueError, TypeError) as e:
        raise KeystoreError(f"archivo de billetera corrupto: {e}") from None
    data = json.loads(pt)
    sec = Secrets(int(data["sign"], 16), int(data["vote"], 16))
    # verificación de integridad: las claves descifradas corresponden a las públicas
    if public_info(sec) != {k: doc[k] for k in ("address", "sign_pub", "vote_pub")}:
        raise KeystoreError("las claves descifradas no coinciden con las públicas")
    return sec


class WalletStore:
    """Directorio de billeteras cifradas (una por archivo JSON)."""

    def __init__(self, directory: str):
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        self._lock = threading.Lock()

    def _path(self, name: str) -> str:
        if not NAME_RE.match(name or ""):
            raise KeystoreError("nombre inválido (solo letras, números, _ y -, máx. 32)")
        return os.path.join(self.dir, f"{name}.json")

    def exists(self, name: str) -> bool:
        return os.path.exists(self._path(name))

    def _save(self, name: str, password: str, sec: Secrets) -> dict:
        """Escritura atómica y SIN sobrescribir. Varios nodos (procesos) comparten
        el directorio: con exists()+replace() dos procesos podían crear la misma
        billetera a la vez y uno borraba las claves del otro. os.link falla si el
        destino ya existe, en NTFS y en POSIX."""
        path = self._path(name)
        doc = encrypt_secrets(name, password, sec)
        tmp = f"{path}.{secrets.token_hex(6)}.tmp"     # temporal único por proceso
        with self._lock:
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(doc, f, indent=2)
                os.link(tmp, path)
            except FileExistsError:
                raise KeystoreError(f"ya existe una billetera llamada '{name}'") from None
            finally:
                if os.path.exists(tmp):
                    os.remove(tmp)
        return self.public(name)

    def create(self, name: str, password: str) -> dict:
        return self._save(name, password, Secrets(random_scalar(), random_scalar()))

    def import_secrets(self, name: str, password: str, sec: Secrets) -> dict:
        if not (0 < sec.sign < N and 0 < sec.vote < N):
            raise KeystoreError("claves fuera de rango")
        return self._save(name, password, sec)

    def load(self, name: str) -> dict:
        path = self._path(name)
        if not os.path.exists(path):
            raise KeystoreError(f"no existe la billetera '{name}'")
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def public(self, name: str) -> dict:
        d = self.load(name)
        return {k: d[k] for k in ("name", "address", "sign_pub", "vote_pub")}

    def unlock(self, name: str, password: str) -> Secrets:
        return decrypt_secrets(self.load(name), password)

    def list(self):
        out = []
        for fn in sorted(os.listdir(self.dir)):
            if fn.endswith(".json"):
                try:
                    out.append(self.public(fn[:-5]))
                except (KeystoreError, ValueError, KeyError):
                    continue
        return out
