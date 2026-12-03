"""Reglas de consenso de VotoChain.

* Consenso Nakamoto (PoW): cada bloque debe cumplir hash < target.
* Ajuste de dificultad cada `retarget_interval` bloques, igual que en las
  notas de Bitcoin: T_nuevo = T · t_real / t_esperado, acotado a ×4.
* Resolución de conflictos: entre cadenas válidas gana la de MAYOR TRABAJO
  ACUMULADO Σ 2^256/(T+1) (no simplemente la más larga). En empate se
  conserva la primera vista.
* Estado derivado (elecciones, padrones, imágenes de clave y conteo) que se
  reconstruye reproduciendo los bloques: nada se acepta "porque sí".
"""
import copy
import json
import os
import re
import statistics
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

from . import transactions as T
from .block import (GENESIS_PREV, MINER_RE, block_hash, new_block, work_of)
from .hashing import canonical, sha256_hex
from .merkle import merkle_proof, merkle_root
from .signatures import address_of

BLOCK_KEYS = {"index", "timestamp", "prev_hash", "merkle_root", "target", "nonce",
              "miner", "txs", "hash"}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MAX_MEMPOOL = 5000


class BlockInvalid(ValueError):
    def __init__(self, index, reason):
        super().__init__(f"bloque #{index}: {reason}")
        self.index = index
        self.reason = reason


@dataclass
class ChainParams:
    initial_target: int = 1 << (256 - 18)      # ~262 mil intentos en promedio
    max_target: int = 1 << (256 - 12)          # lo más fácil permitido
    min_target: int = 1 << (256 - 40)          # lo más difícil permitido
    target_block_ms: int = 6000                # tiempo objetivo entre bloques
    retarget_interval: int = 5
    max_txs_per_block: int = 100
    max_future_ms: int = 2 * 60 * 1000
    genesis_timestamp: int = 1_764_633_600_000  # fijo: todos los nodos comparten génesis


def make_genesis(params: ChainParams) -> dict:
    g = new_block(0, GENESIS_PREV, [], params.initial_target, "genesis",
                  timestamp=params.genesis_timestamp)
    g["hash"] = block_hash(g)
    return g


# ===================================================================== estado
class ChainState:
    """Estado mundial derivado de la cadena."""

    def __init__(self):
        self.elections = {}   # election_id -> dict
        self.tx_index = {}    # txid -> altura del bloque que la incluye

    def clone(self):
        return copy.deepcopy(self)


class SigCache:
    """Cache de firmas de anillo ya verificadas (clave: hash del tx completo).

    Es seguro porque el anillo queda fijado por el election_id, que es el hash
    del contenido de la elección: otro padrón implicaría otro id.
    """

    def __init__(self, limit=50_000):
        self._d = OrderedDict()
        self._limit = limit
        self._lock = threading.Lock()

    def check(self, tx, ring) -> bool:
        key = sha256_hex(canonical(tx))
        with self._lock:
            if key in self._d:
                return True
        ok = T.verify_vote_signature(tx, ring)
        if ok:
            with self._lock:
                self._d[key] = True
                if len(self._d) > self._limit:
                    self._d.popitem(last=False)
        return ok


def apply_tx(state: ChainState, tx: dict, height: int, sigcache: SigCache, verify=True):
    """Aplica una transacción al estado, verificándola en contexto.
    Lanza TxInvalid con la razón si no es aceptable."""
    if verify:
        T.check_stateless(tx)
    tid = T.txid(tx)
    if tid in state.tx_index:
        # el txid de un voto no incluye la firma: repetir la misma papeleta da el mismo txid,
        # y eso es justamente un doble voto
        if tx.get("type") == T.VOTE:
            raise T.TxInvalid("DOBLE VOTO: esta imagen de clave ya votó en la elección")
        raise T.TxInvalid("transacción repetida (ya está en la cadena)")
    body = tx["body"]
    kind = tx["type"]

    if kind == T.ELECTION_CREATE:
        state.elections[tid] = {
            "id": tid, "title": body["title"], "description": body["description"],
            "options": list(body["options"]), "voters": list(body["voters"]),
            "authority": body["authority"], "authority_address": address_of(body["authority"]),
            "created_height": height, "created_at": body["created_at"],
            "closed": False, "closed_height": None,
            "key_images": [], "tally": [0] * len(body["options"]),
        }

    elif kind == T.ELECTION_CLOSE:
        e = state.elections.get(body["election_id"])
        if e is None:
            raise T.TxInvalid("la elección no existe")
        if e["closed"]:
            raise T.TxInvalid("la elección ya estaba cerrada")
        if body["authority"] != e["authority"]:
            raise T.TxInvalid("solo la autoridad que creó la elección puede cerrarla")
        e["closed"] = True
        e["closed_height"] = height

    elif kind == T.VOTE:
        e = state.elections.get(body["election_id"])
        if e is None:
            raise T.TxInvalid("la elección no existe")
        if e["closed"]:
            raise T.TxInvalid("la elección está cerrada: ya no se aceptan votos")
        if not (0 <= body["choice"] < len(e["options"])):
            raise T.TxInvalid("opción fuera de rango")
        if body["key_image"] in e["key_images"]:
            raise T.TxInvalid("DOBLE VOTO: esta imagen de clave ya votó en la elección")
        if verify and not sigcache.check(tx, e["voters"]):
            raise T.TxInvalid("firma de anillo inválida: el voto no proviene del padrón")
        e["key_images"].append(body["key_image"])
        e["tally"][body["choice"]] += 1
    state.tx_index[tid] = height


# ================================================================= blockchain
class Blockchain:
    def __init__(self, params: ChainParams = None):
        self.params = params or ChainParams()
        self.lock = threading.RLock()
        self.sigcache = SigCache()
        self.genesis = make_genesis(self.params)
        self.blocks = [copy.deepcopy(self.genesis)]
        self.state = ChainState()
        self.mempool = OrderedDict()   # txid -> tx
        self.tampered = False          # lo activa el laboratorio de ataques

    # ------------------------------------------------------------ consultas
    @property
    def tip(self):
        return self.blocks[-1]

    @property
    def height(self):
        return len(self.blocks) - 1

    @staticmethod
    def total_work(blocks) -> int:
        return sum(work_of(b["target"]) for b in blocks)

    @staticmethod
    def safe_total_work(blocks):
        """Trabajo de una cadena recibida de la red, o None si está mal formada.
        (Antes un target no hexadecimal lanzaba una excepción no controlada.)"""
        if not isinstance(blocks, list) or not blocks:
            return None
        try:
            if any(not isinstance(b, dict) or not isinstance(b.get("target"), str)
                   or not HEX64.match(b["target"]) for b in blocks):
                return None
            return sum(work_of(b["target"]) for b in blocks)
        except (TypeError, ValueError):
            return None

    def expected_target(self, blocks, height: int) -> int:
        """Target que DEBE tener el bloque `height` dada la cadena previa."""
        p = self.params
        if height == 0:
            return p.initial_target
        prev_target = int(blocks[height - 1]["target"], 16)
        k = p.retarget_interval
        if height % k != 0 or height <= k:
            return prev_target
        first, last = blocks[height - k], blocks[height - 1]
        expected = (k - 1) * p.target_block_ms
        actual = last["timestamp"] - first["timestamp"]
        actual = max(expected // 4, min(actual, expected * 4))   # acota a ×4
        new = prev_target * actual // expected
        return max(p.min_target, min(new, p.max_target))

    def next_target(self) -> int:
        return self.expected_target(self.blocks, len(self.blocks))

    def median_time_past(self, blocks, height) -> int:
        window = [b["timestamp"] for b in blocks[max(0, height - 11):height]]
        return int(statistics.median(window))

    # ---------------------------------------------------------- validación
    def validate_block(self, block, prev_blocks, state: ChainState, now_ms=None) -> ChainState:
        """Valida `block` como sucesor de `prev_blocks`. Devuelve el nuevo estado."""
        idx = block.get("index", "?") if isinstance(block, dict) else "?"
        if not isinstance(block, dict) or set(block) != BLOCK_KEYS:
            raise BlockInvalid(idx, "estructura de bloque inválida")
        for k in ("index", "timestamp", "nonce"):
            if not isinstance(block[k], int) or isinstance(block[k], bool) or block[k] < 0:
                raise BlockInvalid(idx, f"campo {k} inválido")
        for k in ("prev_hash", "merkle_root", "target", "hash"):
            if not isinstance(block[k], str) or not HEX64.match(block[k]):
                raise BlockInvalid(idx, f"campo {k} debe ser hexadecimal de 64 caracteres")
        height = len(prev_blocks)
        if block["index"] != height:
            raise BlockInvalid(idx, f"índice esperado {height}")
        prev = prev_blocks[-1]
        if block["prev_hash"] != prev["hash"]:
            raise BlockInvalid(idx, "enlace roto: prev_hash no coincide con el hash del bloque anterior")
        if not isinstance(block["miner"], str) or not MINER_RE.match(block["miner"]):
            raise BlockInvalid(idx, "identificador de minero inválido")
        exp_t = self.expected_target(prev_blocks, height)
        if block["target"] != format(exp_t, "064x"):
            raise BlockInvalid(idx, "target incorrecto (no respeta el ajuste de dificultad)")
        if block["timestamp"] <= self.median_time_past(prev_blocks, height):
            raise BlockInvalid(idx, "timestamp no mayor que la mediana de los 11 anteriores")
        now_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        if block["timestamp"] > now_ms + self.params.max_future_ms:
            raise BlockInvalid(idx, "timestamp demasiado en el futuro")
        if block_hash(block) != block["hash"]:
            raise BlockInvalid(idx, "el hash almacenado no coincide con el recalculado (datos alterados)")
        if int(block["hash"], 16) >= exp_t:
            raise BlockInvalid(idx, "prueba de trabajo insuficiente (hash >= target)")
        txs = block["txs"]
        if not isinstance(txs, list) or len(txs) > self.params.max_txs_per_block:
            raise BlockInvalid(idx, "lista de transacciones inválida o demasiado grande")
        try:
            ids = [T.txid(t) for t in txs]
        except (KeyError, TypeError):
            raise BlockInvalid(idx, "transacción mal formada") from None
        if len(set(ids)) != len(ids):
            raise BlockInvalid(idx, "transacciones duplicadas en el bloque")
        if merkle_root(ids) != block["merkle_root"]:
            raise BlockInvalid(idx, "la raíz de Merkle no coincide con las transacciones")
        new_state = state.clone()
        for i, tx in enumerate(txs):
            try:
                apply_tx(new_state, tx, height, self.sigcache)
            except T.TxInvalid as e:
                raise BlockInvalid(idx, f"tx {i} ({ids[i][:12]}…): {e}") from None
        return new_state

    def validate_chain(self, blocks):
        """Valida una cadena completa desde el génesis. Devuelve su estado."""
        if not blocks or canonical(blocks[0]) != canonical(self.genesis):
            raise BlockInvalid(0, "el bloque génesis no coincide")
        state = ChainState()
        prefix = [blocks[0]]
        for b in blocks[1:]:
            state = self.validate_block(b, prefix, state)
            prefix.append(b)
        return state

    def longest_valid_prefix(self, blocks):
        """Para recuperarse de datos corruptos: el prefijo válido más largo."""
        state = ChainState()
        good = [copy.deepcopy(self.genesis)]
        error = None
        if not blocks or canonical(blocks[0]) != canonical(self.genesis):
            return good, state, BlockInvalid(0, "el bloque génesis no coincide")
        for i in range(1, len(blocks)):
            try:
                state = self.validate_block(blocks[i], good, state)
                good.append(blocks[i])
            except BlockInvalid as e:
                error = e
                break
        return good, state, error

    # ---------------------------------------------------------- mutaciones
    def add_block(self, block) -> str:
        """'appended' | 'duplicate' | 'unknown_parent' (hay que sincronizar).
        Lanza BlockInvalid si el bloque extiende la punta pero no es válido."""
        if not isinstance(block, dict):
            raise BlockInvalid("?", "el bloque debe ser un objeto")
        with self.lock:
            if any(b["hash"] == block.get("hash") for b in self.blocks[-50:]):
                return "duplicate"
            if block.get("prev_hash") != self.tip["hash"]:
                return "unknown_parent"
            self.state = self.validate_block(block, self.blocks, self.state)
            self.blocks.append(block)
            self._refresh_mempool()
            return "appended"

    def try_replace_chain(self, candidate):
        """Regla de bifurcación: adopta `candidate` si es válida y tiene más
        trabajo acumulado. Devuelve (adoptada: bool, motivo: str)."""
        with self.lock:
            mine = self.total_work(self.blocks) if not self.tampered else -1
            theirs = self.safe_total_work(candidate)
            if theirs is None:
                return False, "cadena recibida inválida: formato incorrecto"
            if theirs <= mine:
                return False, "la cadena recibida no tiene más trabajo acumulado"
            try:
                new_state = self.validate_chain(candidate)
            except BlockInvalid as e:
                return False, f"cadena recibida inválida: {e}"
            new_ids = set(new_state.tx_index)
            orphaned = [t for b in self.blocks[1:] for t in b["txs"] if T.txid(t) not in new_ids]
            fork_point = 0
            for a, b in zip(self.blocks, candidate):
                if a["hash"] != b["hash"]:
                    break
                fork_point = a["index"]
            dropped = self.height - fork_point
            was_tampered = self.tampered
            self.blocks = candidate
            self.state = new_state
            self.tampered = False
            for t in orphaned:                       # las tx huérfanas regresan al mempool
                self.mempool.setdefault(T.txid(t), t)
            self._refresh_mempool()                  # ...si siguen siendo válidas
            returned = sum(1 for t in orphaned if T.txid(t) in self.mempool)
            if was_tampered:
                return True, "la copia local alterada fue sustituida por una copia válida de la red"
            return True, (f"reorganización: bifurcación en #{fork_point}, "
                          f"{dropped} bloque(s) reemplazado(s), {returned} tx devueltas al mempool")

    def _simulated_state(self):
        st = self.state.clone()
        for tx in self.mempool.values():
            apply_tx(st, tx, self.height + 1, self.sigcache, verify=False)
        return st

    def _refresh_mempool(self):
        """Descarta del mempool lo que ya entró a la cadena o dejó de ser válido."""
        st = self.state.clone()
        keep = OrderedDict()
        for tid, tx in self.mempool.items():
            try:
                apply_tx(st, tx, self.height + 1, self.sigcache)
                keep[tid] = tx
            except T.TxInvalid:
                continue
        self.mempool = keep

    def add_transaction(self, tx) -> str:
        """Valida contra la punta + mempool. Devuelve txid o lanza TxInvalid."""
        T.check_stateless(tx)
        tid = T.txid(tx)
        with self.lock:
            if tid in self.mempool:
                return tid
            if len(self.mempool) >= MAX_MEMPOOL:
                raise T.TxInvalid("mempool lleno: intenta más tarde")
            st = self._simulated_state()
            apply_tx(st, tx, self.height + 1, self.sigcache)
            self.mempool[tid] = tx
            return tid

    def block_template(self, miner: str) -> dict:
        with self.lock:
            st = self.state.clone()
            chosen = []
            for tx in list(self.mempool.values()):
                if len(chosen) >= self.params.max_txs_per_block:
                    break
                try:
                    apply_tx(st, tx, self.height + 1, self.sigcache)
                    chosen.append(tx)
                except T.TxInvalid:
                    continue
            ts = max(int(time.time() * 1000), self.median_time_past(self.blocks, len(self.blocks)) + 1)
            return new_block(len(self.blocks), self.tip["hash"], chosen, self.next_target(),
                             miner, timestamp=ts)

    # ----------------------------------------------------------- recibos
    def find_tx(self, tid: str):
        with self.lock:
            h = self.state.tx_index.get(tid)
            if h is None:
                return None
            b = self.blocks[h]
            ids = [T.txid(t) for t in b["txs"]]
            pos = ids.index(tid)
            return {"txid": tid, "block_index": h, "block_hash": b["hash"],
                    "merkle_root": b["merkle_root"], "position": pos,
                    "proof": merkle_proof(ids, pos), "tx": b["txs"][pos],
                    "confirmations": self.height - h + 1}

    # ------------------------------------------------------------ auditoría
    def audit(self):
        """Revisión bloque por bloque que NO se detiene en el primer error:
        sirve para mostrar exactamente qué se rompió tras una alteración."""
        with self.lock:
            report = []
            state = ChainState()
            for i, b in enumerate(self.blocks):
                issues = []
                if i == 0:
                    if canonical(b) != canonical(self.genesis):
                        issues.append("el génesis fue modificado")
                    report.append({"index": 0, "hash": b["hash"], "ok": not issues, "issues": issues})
                    continue
                prev = self.blocks[i - 1]
                if b["prev_hash"] != prev["hash"]:
                    issues.append("enlace roto: prev_hash ≠ hash del bloque anterior")
                recalculated = block_hash(b)
                if recalculated != b["hash"]:
                    issues.append(f"hash alterado: almacenado {b['hash'][:12]}…, recalculado {recalculated[:12]}…")
                if int(b["hash"], 16) >= int(b["target"], 16):
                    issues.append("no cumple la prueba de trabajo")
                if b["target"] != format(self.expected_target(self.blocks, i), "064x"):
                    issues.append("target no respeta el ajuste de dificultad")
                ids = [T.txid(t) for t in b["txs"]]
                if merkle_root(ids) != b["merkle_root"]:
                    issues.append("raíz de Merkle no coincide con las transacciones")
                for j, tx in enumerate(b["txs"]):
                    try:
                        apply_tx(state, tx, i, self.sigcache)
                    except T.TxInvalid as e:
                        issues.append(f"tx {j}: {e}")
                report.append({"index": i, "hash": b["hash"], "ok": not issues, "issues": issues})
            return report

    def truncate_to_valid(self):
        """Descarta desde el primer bloque inválido (autorreparación)."""
        with self.lock:
            good, state, err = self.longest_valid_prefix(self.blocks)
            removed = len(self.blocks) - len(good)
            self.blocks, self.state = good, state
            self.tampered = False
            self._refresh_mempool()
            return removed, (str(err) if err else None)

    # ---------------------------------------------------------- persistencia
    def save(self, path):
        with self.lock:
            data = {"blocks": self.blocks, "mempool": list(self.mempool.values())}
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(tmp, path)

    def load(self, path):
        """Carga desde disco SIN confiar en el archivo: se revalida todo."""
        if not os.path.exists(path):
            return None
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("no es un objeto JSON")
        except (OSError, ValueError) as e:
            # archivo ilegible: se aparta (no se borra) y se arranca desde el génesis
            os.replace(path, path + ".corrupto")
            return f"archivo de cadena ilegible ({e}); se guardó como .corrupto y se resincroniza"
        with self.lock:
            good, state, err = self.longest_valid_prefix(data.get("blocks", []))
            self.blocks, self.state = good, state
            for tx in data.get("mempool", []):
                try:
                    self.add_transaction(tx)
                except (T.TxInvalid, KeyError, TypeError, ValueError):
                    continue          # tx que ya no es válida: se descarta
            return str(err) if err else None
