"""Funciones hash y codificación canónica.

Todo lo que se firma o se hashea pasa primero por `canonical()`: JSON con
llaves ordenadas, sin espacios y en UTF-8. Así dos nodos distintos obtienen
exactamente los mismos bytes para el mismo objeto (si no, el mismo bloque
tendría hashes distintos en cada nodo).
"""
import hashlib
import json


def canonical(obj) -> bytes:
    """Serialización determinista de un objeto JSON."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def double_sha256_hex(data: bytes) -> str:
    """SHA256(SHA256(x)), como en Bitcoin (evita ataques de extensión de longitud)."""
    return hashlib.sha256(hashlib.sha256(data).digest()).hexdigest()


def tagged_hash(tag: str, *parts: bytes) -> bytes:
    """Hash con separación de dominio y codificación inyectiva.

    Cada pieza va precedida de su longitud (4 bytes), así ("ab","c") y
    ("a","bc") nunca producen la misma entrada. La etiqueta evita que un hash
    calculado en un contexto (p. ej. un voto) sea válido en otro.
    """
    h = hashlib.sha512()
    tag_b = tag.encode()
    h.update(len(tag_b).to_bytes(4, "big") + tag_b)
    for p in parts:
        h.update(len(p).to_bytes(4, "big") + p)
    return h.digest()
