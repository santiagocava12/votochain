"""Árbol de Merkle con separación de dominio (estilo RFC 6962).

hoja  = SHA256(0x00 ‖ txid)
nodo  = SHA256(0x01 ‖ izq ‖ der)

Los prefijos distintos impiden hacer pasar un nodo interno por una hoja
(ataque de segunda preimagen). Si un nivel tiene número impar de nodos se
duplica el último, como en Bitcoin; por eso la cadena rechaza txids
repetidos dentro de un bloque (CVE-2012-2459).
"""
from .hashing import sha256

EMPTY_ROOT = "0" * 64


def _leaf(txid_hex: str) -> bytes:
    return sha256(b"\x00" + bytes.fromhex(txid_hex))


def _node(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def merkle_root(txids) -> str:
    if not txids:
        return EMPTY_ROOT
    level = [_leaf(t) for t in txids]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0].hex()


def merkle_proof(txids, index: int):
    """Camino de hermanos desde la hoja `index` hasta la raíz: O(log n)."""
    if not 0 <= index < len(txids):
        raise IndexError("índice fuera del bloque")
    proof = []
    level = [_leaf(t) for t in txids]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sib = index ^ 1
        proof.append({"hash": level[sib].hex(), "side": "left" if sib < index else "right"})
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        index //= 2
    return proof


def verify_proof(txid_hex: str, proof, root_hex: str) -> bool:
    try:
        h = _leaf(txid_hex)
        for step in proof:
            sib = bytes.fromhex(step["hash"])
            h = _node(sib, h) if step["side"] == "left" else _node(h, sib)
        return h.hex() == root_hex
    except (KeyError, ValueError, TypeError):
        return False
