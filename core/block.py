"""Bloques y prueba de trabajo (PoW).

Encabezado (texto canónico, campos separados por '|'):
    VC1 | índice | timestamp | hash_anterior | raíz_merkle | target | minero | nonce
hash = SHA256(SHA256(encabezado))
Un bloque es válido si int(hash) < target (como en Bitcoin: un target más
pequeño significa más ceros al inicio y más trabajo esperado).
"""
import hashlib
import re
import time

from .hashing import double_sha256_hex
from .merkle import merkle_root
from .transactions import txid

MINER_RE = re.compile(r"^[A-Za-z0-9_\-.:]{1,64}$")
GENESIS_PREV = "0" * 64


def header_prefix(index, timestamp, prev_hash, mroot, target_hex, miner) -> str:
    return f"VC1|{index}|{timestamp}|{prev_hash}|{mroot}|{target_hex}|{miner}|"


def block_hash(b: dict) -> str:
    pre = header_prefix(b["index"], b["timestamp"], b["prev_hash"], b["merkle_root"],
                        b["target"], b["miner"])
    return double_sha256_hex((pre + str(b["nonce"])).encode())


def work_of(target_hex: str) -> int:
    """Trabajo esperado = 2^256 / (target + 1): número medio de intentos."""
    return (1 << 256) // (int(target_hex, 16) + 1)


def leading_zero_bits(hash_hex: str) -> int:
    v = int(hash_hex, 16)
    return 256 - v.bit_length()


def new_block(index, prev_hash, txs, target: int, miner: str, timestamp=None) -> dict:
    return {
        "index": index,
        "timestamp": timestamp if timestamp is not None else int(time.time() * 1000),
        "prev_hash": prev_hash,
        "merkle_root": merkle_root([txid(t) for t in txs]),
        "target": format(target, "064x"),
        "nonce": 0,
        "miner": miner,
        "txs": txs,
        "hash": "",
    }


def mine(block: dict, should_abort=None, check_every: int = 20000, on_progress=None):
    """Busca un nonce tal que hash < target.

    Devuelve (bloque, estadísticas) o (None, None) si se abortó.

    El prefijo del encabezado se codifica una sola vez; en el ciclo solo
    cambia el nonce (como el minero de las notas de clase).
    """
    target = int(block["target"], 16)
    pre = header_prefix(block["index"], block["timestamp"], block["prev_hash"],
                        block["merkle_root"], block["target"], block["miner"]).encode()
    sha = hashlib.sha256
    nonce = block_start_nonce = block["nonce"]
    start = time.time()
    while True:
        for _ in range(check_every):
            h = sha(sha(pre + str(nonce).encode()).digest()).hexdigest()
            if int(h, 16) < target:
                block["nonce"] = nonce
                block["hash"] = h
                return block, {"attempts": nonce + 1 - block_start_nonce,
                               "seconds": round(time.time() - start, 3)}
            nonce += 1
        if on_progress:
            on_progress(nonce)
        if should_abort and should_abort():
            return None, None
