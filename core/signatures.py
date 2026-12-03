"""Firmas ECDSA sobre secp256k1 con la biblioteca auditada `cryptography`.

Las usan las autoridades electorales para crear y cerrar elecciones: ahí
NO queremos anonimato, queremos no repudio (se sabe exactamente quién creó
la elección).
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec as cec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

from .ec import N
from .hashing import sha256_hex

CURVE = cec.SECP256K1()


def _priv(secret: int):
    return cec.derive_private_key(secret, CURVE)


def public_key_hex(secret: int) -> str:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return _priv(secret).public_key().public_bytes(
        Encoding.X962, PublicFormat.CompressedPoint).hex()


def address_of(pub_hex: str) -> str:
    """Dirección legible: 'vc' + 40 hex del SHA-256 de la clave pública."""
    return "vc" + sha256_hex(bytes.fromhex(pub_hex))[:40]


def sign(secret: int, message: bytes) -> str:
    der = _priv(secret).sign(message, cec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    if s > N // 2:          # forma low-S: elimina la maleabilidad (s, N-s)
        s = N - s
    return format(r, "064x") + format(s, "064x")


def verify(pub_hex: str, message: bytes, sig_hex: str) -> bool:
    try:
        if len(sig_hex) != 128:
            return False
        r, s = int(sig_hex[:64], 16), int(sig_hex[64:], 16)
        if not (0 < r < N and 0 < s <= N // 2):
            return False
        pub = cec.EllipticCurvePublicKey.from_encoded_point(CURVE, bytes.fromhex(pub_hex))
        pub.verify(encode_dss_signature(r, s), message, cec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
