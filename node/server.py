"""Nodo de VotoChain: API REST + red P2P + minero + billetera local.

Cada nodo es un proceso independiente con su propia copia de la cadena
(data/node_<puerto>/chain.json). Los nodos se comunican por HTTP:

  * difusión (gossip): al recibir una tx o un bloque nuevo y válido, el nodo
    lo reenvía a sus pares;
  * sincronización: cada pocos segundos pregunta a sus pares por su trabajo
    acumulado y, si alguno tiene una cadena más pesada, la descarga, la
    VALIDA completa y la adopta (regla de mayor trabajo acumulado).

Uso:  py -m node.server --port 5001 --peers http://127.0.0.1:5002,http://127.0.0.1:5003
"""
import argparse
import copy
import json
import logging
import os
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
from collections import deque

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from core import ec, lsag, shamir  # noqa: E402
from core import transactions as T  # noqa: E402
from core.block import block_hash, header_prefix, leading_zero_bits, mine, work_of  # noqa: E402
from core.chain import Blockchain, BlockInvalid, ChainParams  # noqa: E402
from core.ec import point_hex, scalar_mult  # noqa: E402
from core.keystore import (KeystoreError, Secrets, WalletStore, WrongPassword,  # noqa: E402
                           public_info)
from core.merkle import merkle_root, verify_proof  # noqa: E402

SYNC_INTERVAL = 3.0
HTTP_TIMEOUT = 4.0
MAX_REQUEST_BYTES = 4 * 1024 * 1024      # cuerpo máximo de una petición entrante
MAX_PEER_RESPONSE = 32 * 1024 * 1024     # respuesta máxima aceptada de un par
MAX_PEERS = 16
PEER_BAN_SECONDS = 60                    # castigo a un par que envía una cadena inválida
UNLOCK_MAX_FAILS = 5                     # intentos de contraseña antes de bloquear
UNLOCK_LOCK_SECONDS = 30


class ApiError(Exception):
    def __init__(self, msg, status=400):
        super().__init__(msg)
        self.status = status


class Node:
    def __init__(self, port, peers, data_dir, wallet_dir, params=None, attack_lab=True):
        self.port = port
        self.url = f"http://127.0.0.1:{port}"
        self.node_id = f"nodo-{port}"
        self.peers = set(p.rstrip("/") for p in peers if p and p.rstrip("/") != self.url)
        self.data_dir = data_dir
        os.makedirs(data_dir, exist_ok=True)
        self.chain_path = os.path.join(data_dir, "chain.json")
        self.chain = Blockchain(params or ChainParams())
        self.wallets = WalletStore(wallet_dir)
        self.online = True
        self.automine = False
        self.mine_lock = threading.Lock()
        self.mining = False
        self.last_mining = None
        self.events = deque(maxlen=200)
        self.peer_status = {}
        self.banned = {}               # par -> instante hasta el que se ignora
        self.unlock_fails = {}         # billetera -> (fallos, bloqueada_hasta)
        self.attack_lab = attack_lab
        self._stop = threading.Event()

        err = self.chain.load(self.chain_path)
        if err:
            self.log("warn", f"Al cargar de disco se detectó un bloque inválido y se descartó: {err}")
        self.log("info", f"Nodo iniciado en {self.url} con altura {self.chain.height}")

    # ----------------------------------------------------------- utilidades
    def log(self, level, msg):
        self.events.appendleft({"ts": int(time.time() * 1000), "level": level, "msg": msg})

    def save(self):
        self.chain.save(self.chain_path)

    def _http(self, method, url, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Content-Type": "application/json", "X-From-Peer": self.url})
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
            raw = r.read(MAX_PEER_RESPONSE + 1)      # nunca leer sin límite lo que manda un par
            if len(raw) > MAX_PEER_RESPONSE:
                raise ValueError("respuesta del par demasiado grande")
            return json.loads(raw.decode())

    def broadcast(self, path, payload, exclude=None):
        if not self.online:
            return
        for peer in list(self.peers):
            if peer == exclude:
                continue
            threading.Thread(target=self._send_quiet, args=(peer + path, payload),
                             daemon=True).start()

    def _send_quiet(self, url, payload):
        try:
            self._http("POST", url, payload)
        except (urllib.error.URLError, OSError, ValueError):
            pass

    # -------------------------------------------------------- sincronización
    def sync_once(self):
        """Pregunta a cada par su trabajo; si alguno tiene más, descarga y valida."""
        if not self.online:
            return
        my_work = Blockchain.total_work(self.chain.blocks) if not self.chain.tampered else -1
        best = None
        now = time.time()
        for peer in list(self.peers):
            if self.banned.get(peer, 0) > now:
                continue
            try:
                st = self._http("GET", peer + "/api/status")
                self.peer_status[peer] = {"ok": True, "height": st["height"], "tip": st["tip"],
                                          "online": st["online"], "seen": int(time.time() * 1000)}
                if st["online"] and int(st["work"]) > my_work and (best is None or int(st["work"]) > best[1]):
                    best = (peer, int(st["work"]))
            except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError):
                self.peer_status[peer] = {"ok": False, "seen": int(time.time() * 1000)}
        if best:
            self.pull_chain(best[0])

    def pull_chain(self, peer):
        if self.banned.get(peer, 0) > time.time():
            return False
        try:
            data = self._http("GET", peer + "/api/chain")
            blocks = data["blocks"]
        except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError) as e:
            self.log("warn", f"No se pudo descargar la cadena de {peer}: {e}")
            return False
        adopted, why = self.chain.try_replace_chain(blocks)
        if adopted:
            self.save()
            self.log("sync", f"Cadena de {peer} adoptada (altura {self.chain.height}). {why}")
        elif "inválida" in why:
            # sin castigo, un par malicioso que anuncia mucho trabajo nos obligaría
            # a descargar y validar su cadena cada 3 s (DoS)
            self.banned[peer] = time.time() + PEER_BAN_SECONDS
            self.log("reject", f"Cadena de {peer} rechazada y par ignorado {PEER_BAN_SECONDS} s: {why}")
        return adopted

    def sync_loop(self):
        while not self._stop.is_set():
            try:
                self.sync_once()
            except Exception as e:  # el hilo de fondo nunca debe morir
                self.log("error", f"error en sincronización: {e}")
            self._stop.wait(SYNC_INTERVAL)

    # ---------------------------------------------------------------- minado
    def mine_block(self):
        """Mina un bloque sobre la punta actual. Aborta si la punta cambia
        (otro nodo ganó la carrera) y devuelve None en ese caso."""
        if not self.mine_lock.acquire(blocking=False):
            raise ApiError("el nodo ya está minando", 409)
        try:
            self.mining = True
            template = self.chain.block_template(self.node_id)
            prev = template["prev_hash"]
            blk, stats = mine(template, should_abort=lambda: (
                self.chain.tip["hash"] != prev or self._stop.is_set()))
            if blk is None:
                self.log("info", "Minado abortado: llegó un bloque de otro nodo primero")
                return None
            try:
                status = self.chain.add_block(blk)
            except BlockInvalid as e:
                self.log("error", f"Bloque propio rechazado: {e}")
                return None
            if status != "appended":
                return None
            self.save()
            self.last_mining = {**stats, "index": blk["index"], "hash": blk["hash"]}
            self.log("mine", f"Bloque #{blk['index']} minado con {stats['attempts']:,} intentos "
                             f"en {stats['seconds']} s ({len(blk['txs'])} tx) → {blk['hash'][:16]}…")
            self.broadcast("/api/block", {"block": blk, "origin": self.url})
            return blk
        finally:
            self.mining = False
            self.mine_lock.release()

    def automine_loop(self):
        while not self._stop.is_set():
            if self.automine:
                try:
                    self.mine_block()
                except ApiError:
                    pass
                except Exception as e:
                    self.log("error", f"error al minar: {e}")
                self._stop.wait(0.3)
            else:
                self._stop.wait(0.5)

    # ------------------------------------------------------------- recepción
    def receive_block(self, block, origin=None):
        if not isinstance(block, dict):
            raise ApiError("se esperaba un bloque")
        # `origin` lo escribe quien envía: solo se usa si es un par configurado.
        # Antes cualquiera podía hacer que el nodo descargara de una URL arbitraria (SSRF).
        if origin not in self.peers:
            origin = None
        try:
            status = self.chain.add_block(block)
        except BlockInvalid as e:
            self.log("reject", f"Bloque rechazado de {origin or 'desconocido'}: {e}")
            raise ApiError(str(e)) from None
        if status == "appended":
            self.save()
            self.log("block", f"Bloque #{block['index']} recibido de {origin} y validado")
            self.broadcast("/api/block", {"block": block, "origin": self.url}, exclude=origin)
        elif status == "unknown_parent" and origin:
            self.log("sync", f"Bloque #{block.get('index')} de {origin} no encaja en la punta: sincronizando")
            threading.Thread(target=self.pull_chain, args=(origin,), daemon=True).start()
        return status

    def receive_tx(self, tx, origin=None):
        try:
            tid = T.txid(tx)
        except (KeyError, TypeError):
            raise ApiError("transacción mal formada") from None
        if tid in self.chain.mempool:      # ya conocida: no registrar ni reenviar (evita eco)
            return tid
        try:
            tid = self.chain.add_transaction(tx)
        except (T.TxInvalid, lsag.RingSignatureError) as e:
            self.log("reject", f"Transacción rechazada: {e}")
            raise ApiError(str(e)) from None
        except (KeyError, TypeError, ValueError):
            raise ApiError("transacción mal formada") from None
        self.save()
        self.log("tx", f"{tx['type']} {tid[:12]}… aceptada en mempool")
        self.broadcast("/api/tx", {"tx": tx, "origin": self.url}, exclude=origin)
        return tid

    # ------------------------------------------------------------ billetera
    def unlock(self, name, password):
        """Descifra una billetera con freno a la fuerza bruta: tras
        UNLOCK_MAX_FAILS contraseñas erróneas se bloquea UNLOCK_LOCK_SECONDS."""
        fails, until = self.unlock_fails.get(name, (0, 0))
        if until > time.time():
            raise ApiError(f"demasiados intentos fallidos; espera {int(until - time.time()) + 1} s", 429)
        try:
            sec = self.wallets.unlock(name, password)
        except WrongPassword as e:
            fails += 1
            lock = time.time() + UNLOCK_LOCK_SECONDS if fails >= UNLOCK_MAX_FAILS else 0
            self.unlock_fails[name] = (0 if lock else fails, lock)
            if lock:
                self.log("warn", f"Billetera '{name}' bloqueada {UNLOCK_LOCK_SECONDS} s por intentos fallidos")
            raise ApiError(str(e), 401) from None
        except KeystoreError as e:
            raise ApiError(str(e)) from None
        self.unlock_fails.pop(name, None)
        return sec

    def allowed_origins(self):
        """Orígenes de navegador autorizados: la interfaz servida por este nodo o
        por sus pares (127.0.0.1 o localhost)."""
        out = set()
        for u in [self.url, *self.peers]:
            out.add(u)
            out.add(u.replace("127.0.0.1", "localhost"))
        return out


# ================================================================= Flask API
def create_app(node: Node) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = MAX_REQUEST_BYTES
    web_dir = os.path.join(BASE, "web")

    # CORS: antes era "*", así que CUALQUIER página web abierta en el navegador
    # podía llamar a la API local (crear elecciones, probar contraseñas, alterar
    # la cadena). Ahora solo los orígenes de la red; los demás se rechazan.
    @app.before_request
    def check_origin():
        origin = request.headers.get("Origin")
        if origin and origin not in node.allowed_origins():
            return jsonify({"ok": False, "error": "origen no autorizado"}), 403
        if request.path.startswith("/api/attack/") and not node.attack_lab:
            return jsonify({"ok": False, "error": "laboratorio de ataques desactivado (--no-attack-lab)"}), 403
        return None

    @app.after_request
    def cors(resp):
        origin = request.headers.get("Origin")
        if origin and origin in node.allowed_origins():
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Vary"] = "Origin"
            resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
            resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        return resp

    @app.errorhandler(ApiError)
    def api_error(e):
        return jsonify({"ok": False, "error": str(e)}), e.status

    @app.errorhandler(Exception)
    def unexpected(e):
        if isinstance(e, HTTPException):
            return jsonify({"ok": False, "error": e.description}), e.code
        traceback.print_exc()          # antes se perdía la traza: imposible depurar
        node.log("error", f"error interno: {e}")
        return jsonify({"ok": False, "error": "error interno del nodo"}), 500

    def body():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ApiError("se esperaba un objeto JSON")
        return data

    def from_peer():
        return request.headers.get("X-From-Peer")

    def require(d, *keys):
        for k in keys:
            if d.get(k) in (None, ""):
                raise ApiError(f"falta el campo '{k}'")
        return [d[k] for k in keys]

    # ------------------------------------------------------------- interfaz
    @app.route("/")
    def index():
        return send_from_directory(web_dir, "index.html")

    @app.route("/web/<path:fn>")
    def static_files(fn):
        return send_from_directory(web_dir, fn)

    # ------------------------------------------------------------ estado/red
    @app.get("/api/status")
    def status():
        c = node.chain
        with c.lock:
            work = Blockchain.total_work(c.blocks)
            nt = c.next_target()
            return jsonify({
                "node_id": node.node_id, "url": node.url, "height": c.height,
                "tip": c.tip["hash"], "work": str(work), "work_log2": work.bit_length() - 1,
                "online": node.online, "automine": node.automine, "mining": node.mining,
                "mempool": len(c.mempool), "peers": sorted(node.peers),
                "peer_status": node.peer_status, "tampered": c.tampered,
                "next_target": format(nt, "064x"), "difficulty_bits": 256 - (nt.bit_length() - 1),
                "expected_attempts": str(work_of(format(nt, "064x"))),
                "target_block_ms": c.params.target_block_ms,
                "retarget_interval": c.params.retarget_interval,
                "last_mining": node.last_mining, "elections": len(c.state.elections),
                "attack_lab": node.attack_lab,
            })

    @app.get("/api/events")
    def events():
        return jsonify(list(node.events))

    @app.post("/api/network")
    def network():
        d = body()
        node.online = bool(d.get("online", True))
        node.log("net", "Nodo CONECTADO a la red" if node.online else
                 "Nodo DESCONECTADO (partición de red simulada)")
        if node.online:
            threading.Thread(target=node.sync_once, daemon=True).start()
        return jsonify({"ok": True, "online": node.online})

    @app.post("/api/peers")
    def add_peer():
        (url,) = require(body(), "url")
        url = url.rstrip("/")
        if not url.startswith("http://") and not url.startswith("https://"):
            raise ApiError("URL de par inválida")
        if url != node.url:
            if url not in node.peers and len(node.peers) >= MAX_PEERS:
                raise ApiError(f"máximo {MAX_PEERS} pares")
            node.peers.add(url)
            node.log("net", f"Par agregado: {url}")
        return jsonify({"ok": True, "peers": sorted(node.peers)})

    # ----------------------------------------------------------- cadena
    @app.get("/api/chain")
    def chain():
        if from_peer() and not node.online:
            raise ApiError("nodo desconectado", 503)
        with node.chain.lock:
            return jsonify({"blocks": node.chain.blocks})

    @app.get("/api/blocks")
    def blocks():
        c = node.chain
        with c.lock:
            out = []
            limit = request.args.get("limit", "30")
            limit = max(1, min(int(limit), 200)) if limit.isdigit() else 30
            for b in reversed(c.blocks[-limit:]):
                out.append({k: b[k] for k in ("index", "timestamp", "prev_hash", "merkle_root",
                                              "target", "nonce", "miner", "hash")}
                           | {"tx_count": len(b["txs"]),
                              "zero_bits": leading_zero_bits(b["hash"]),
                              "types": [t["type"] for t in b["txs"]]})
            return jsonify(out)

    @app.get("/api/block/<int:index>")
    def block(index):
        c = node.chain
        with c.lock:
            if not 0 <= index <= c.height:
                raise ApiError("no existe ese bloque", 404)
            b = copy.deepcopy(c.blocks[index])
        b["txids"] = [T.txid(t) for t in b["txs"]]
        b["recomputed_hash"] = block_hash(b)
        b["recomputed_merkle"] = merkle_root(b["txids"])
        b["header"] = header_prefix(b["index"], b["timestamp"], b["prev_hash"], b["merkle_root"],
                                    b["target"], b["miner"]) + str(b["nonce"])
        return jsonify(b)

    @app.post("/api/block")
    def post_block():
        d = body()
        if from_peer() and not node.online:
            raise ApiError("nodo desconectado", 503)
        status = node.receive_block(d.get("block"), d.get("origin"))
        return jsonify({"ok": True, "status": status})

    @app.get("/api/mempool")
    def mempool():
        with node.chain.lock:
            return jsonify([{"txid": k, "type": v["type"], "tx": v}
                            for k, v in node.chain.mempool.items()])

    @app.post("/api/tx")
    def post_tx():
        d = body()
        if from_peer() and not node.online:
            raise ApiError("nodo desconectado", 503)
        tid = node.receive_tx(d.get("tx"), d.get("origin"))
        return jsonify({"ok": True, "txid": tid})

    @app.post("/api/mine")
    def mine_now():
        blk = node.mine_block()
        if blk is None:
            raise ApiError("el minado se abortó porque llegó un bloque nuevo; intenta otra vez", 409)
        return jsonify({"ok": True, "index": blk["index"], "hash": blk["hash"],
                        "stats": node.last_mining})

    @app.post("/api/automine")
    def automine():
        node.automine = bool(body().get("on"))
        node.log("mine", "Minado automático ACTIVADO" if node.automine else "Minado automático detenido")
        return jsonify({"ok": True, "automine": node.automine})

    @app.post("/api/sync")
    def sync_now():
        node.sync_once()
        return jsonify({"ok": True, "height": node.chain.height})

    @app.get("/api/validate")
    def validate():
        report = node.chain.audit()
        return jsonify({"ok": all(r["ok"] for r in report), "blocks": report})

    # ------------------------------------------------------------ billeteras
    @app.get("/api/wallets")
    def wallets():
        return jsonify(node.wallets.list())

    @app.post("/api/wallets")
    def create_wallet():
        name, pw = require(body(), "name", "password")
        try:
            info = node.wallets.create(name, pw)
        except KeystoreError as e:
            raise ApiError(str(e)) from None
        node.log("wallet", f"Billetera '{name}' creada ({info['address']}), cifrada con scrypt + AES-GCM")
        return jsonify({"ok": True, "wallet": info})

    @app.get("/api/wallets/<name>/file")
    def wallet_file(name):
        """Muestra el archivo tal como está en disco: demuestra que va cifrado."""
        try:
            return jsonify(node.wallets.load(name))
        except KeystoreError as e:
            raise ApiError(str(e), 404) from None

    # ------------------------------------------------------------ elecciones
    def election_view(e, include_voters=False):
        out = {k: e[k] for k in ("id", "title", "description", "options", "authority_address",
                                 "created_height", "created_at", "closed", "closed_height")}
        out["voters_count"] = len(e["voters"])
        out["votes_cast"] = len(e["key_images"])
        out["tally"] = e["tally"] if e["closed"] else None   # resultados solo al cerrar
        if include_voters:
            out["voters"] = e["voters"]
            out["key_images"] = e["key_images"]
            out["authority"] = e["authority"]
        return out

    @app.get("/api/elections")
    def elections():
        with node.chain.lock:
            es = sorted(node.chain.state.elections.values(), key=lambda e: -e["created_height"])
            pending = [{"txid": k, "title": v["body"]["title"]} for k, v in node.chain.mempool.items()
                       if v["type"] == T.ELECTION_CREATE]
            return jsonify({"elections": [election_view(e) for e in es], "pending": pending})

    @app.get("/api/elections/<eid>")
    def election(eid):
        with node.chain.lock:
            e = node.chain.state.elections.get(eid)
            if not e:
                raise ApiError("elección no encontrada (¿aún no se mina?)", 404)
            return jsonify(election_view(e, include_voters=True))

    @app.post("/api/elections")
    def create_election():
        d = body()
        name, pw, title = require(d, "wallet", "password", "title")
        options, pubkeys, wnames = (d.get(k, []) for k in ("options", "voter_pubkeys", "voter_wallets"))
        if not all(isinstance(x, list) and all(isinstance(i, str) for i in x)
                   for x in (options, pubkeys, wnames)):
            raise ApiError("options, voter_pubkeys y voter_wallets deben ser listas de texto")
        options = [o for o in options if o.strip()]
        voters = set(pubkeys)
        for wname in wnames:
            try:
                voters.add(node.wallets.public(wname)["vote_pub"])
            except KeystoreError as e:
                raise ApiError(str(e)) from None
        sec = node.unlock(name, pw)
        try:
            tx = T.make_election(sec.sign, title, options, sorted(voters), d.get("description", ""))
        except (T.TxInvalid, lsag.RingSignatureError) as e:
            raise ApiError(str(e)) from None
        tid = node.receive_tx(tx)
        return jsonify({"ok": True, "election_id": tid, "txid": tid})

    @app.post("/api/elections/<eid>/vote")
    def vote(eid):
        d = body()
        name, pw = require(d, "wallet", "password")
        if "choice" not in d:
            raise ApiError("falta la opción")
        with node.chain.lock:
            e = node.chain.state.elections.get(eid)
            if not e:
                raise ApiError("elección no encontrada", 404)
            ring = list(e["voters"])
        sec = node.unlock(name, pw)
        try:
            tx = T.make_vote(sec.vote, eid, ring, int(d["choice"]))
        except lsag.RingSignatureError:
            raise ApiError("esta billetera no está en el padrón de la elección", 403) from None
        except (T.TxInvalid, ValueError) as e:
            raise ApiError(str(e)) from None
        with node.chain.lock:       # el mismo voto aún pendiente: el mempool lo aceptaría en silencio
            if T.txid(tx) in node.chain.mempool:
                raise ApiError("DOBLE VOTO: esta imagen de clave ya tiene un voto pendiente en la elección")
        tid = node.receive_tx(tx)
        return jsonify({"ok": True, "txid": tid, "key_image": tx["body"]["key_image"],
                        "ring_size": len(ring)})

    @app.post("/api/elections/<eid>/close")
    def close(eid):
        name, pw = require(body(), "wallet", "password")
        sec = node.unlock(name, pw)
        tid = node.receive_tx(T.make_close(sec.sign, eid))
        return jsonify({"ok": True, "txid": tid})

    @app.post("/api/elections/<eid>/my-status")
    def my_status(eid):
        """¿Ya voté? Se calcula la imagen de clave localmente y se busca."""
        name, pw = require(body(), "wallet", "password")
        sec = node.unlock(name, pw)
        with node.chain.lock:
            e = node.chain.state.elections.get(eid)
            if not e:
                raise ApiError("elección no encontrada", 404)
            eligible = point_hex(scalar_mult(sec.vote)) in e["voters"]
            ki = lsag.key_image(sec.vote, bytes.fromhex(eid))
            in_chain = ki in e["key_images"]
            in_pool = any(t["type"] == T.VOTE and t["body"]["key_image"] == ki
                          for t in node.chain.mempool.values())
        return jsonify({"eligible": eligible, "key_image": ki, "voted": in_chain, "pending": in_pool})

    # ------------------------------------------------------------- recibos
    @app.get("/api/receipt/<tid>")
    def receipt(tid):
        r = node.chain.find_tx(tid)
        if r is None:
            in_pool = tid in node.chain.mempool
            raise ApiError("la transacción está en el mempool, aún no se mina" if in_pool
                           else "transacción no encontrada en la cadena", 404)
        r["verified_by_node"] = verify_proof(tid, r["proof"], r["merkle_root"])
        return jsonify(r)

    # -------------------------------------------------------------- Shamir
    @app.post("/api/shamir/split")
    def shamir_split():
        d = body()
        name, pw = require(d, "wallet", "password")
        try:
            t, n = int(d.get("t", 3)), int(d.get("n", 5))
        except (TypeError, ValueError):
            raise ApiError("t y n deben ser enteros") from None
        sec = node.unlock(name, pw)
        info = node.wallets.public(name)
        secret = sec.sign.to_bytes(32, "big") + sec.vote.to_bytes(32, "big")
        try:
            shares = shamir.split_secret_bytes(secret, info["address"], t, n)
        except shamir.ShamirError as e:
            raise ApiError(str(e)) from None
        node.log("wallet", f"Respaldo Shamir {t}-de-{n} generado para '{name}'")
        return jsonify({"ok": True, "address": info["address"], "t": t, "n": n, "shares": shares})

    @app.post("/api/shamir/recover")
    def shamir_recover():
        d = body()
        name, pw = require(d, "name", "password")
        shares = [s for s in d.get("shares", []) if isinstance(s, str) and s.strip()]
        def to_secrets(raw):
            return Secrets(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))

        def matches(address, raw):
            sec = to_secrets(raw)
            return 0 < sec.sign < ec.N and 0 < sec.vote < ec.N and public_info(sec)["address"] == address

        try:
            address, raw = shamir.recover_secret_bytes(shares, 64, verify=matches)
        except shamir.ShamirError as e:
            raise ApiError(str(e)) from None
        sec = to_secrets(raw)
        try:
            info = node.wallets.import_secrets(name, pw, sec)
        except KeystoreError as e:
            raise ApiError(str(e)) from None
        node.log("wallet", f"Billetera {address} recuperada con {len(shares)} partes como '{name}'")
        return jsonify({"ok": True, "wallet": info})

    # ------------------------------------------------ laboratorio de ataques
    @app.post("/api/attack/tamper")
    def attack_tamper():
        d = body()
        mode = d.get("mode", "data")
        c = node.chain
        with c.lock:
            idx = d.get("index")
            candidates = [b["index"] for b in c.blocks[1:] if b["txs"]]
            if idx is None:
                if not candidates:
                    raise ApiError("no hay bloques con transacciones para alterar")
                idx = candidates[0]
            idx = int(idx)
            if not 1 <= idx <= c.height or not c.blocks[idx]["txs"]:
                raise ApiError("elige un bloque (≥1) que tenga transacciones")
            b = c.blocks[idx]
            tx = b["txs"][0]
            if tx["type"] == T.VOTE:
                e = c.state.elections.get(tx["body"]["election_id"])
                nopt = len(e["options"]) if e else 2
                before = tx["body"]["choice"]
                tx["body"]["choice"] = (before + 1) % nopt
                what = f"voto cambiado de la opción {before} a la {tx['body']['choice']}"
            elif tx["type"] == T.ELECTION_CREATE:
                tx["body"]["title"] += " (ALTERADO)"
                what = "título de la elección modificado"
            else:
                tx["body"]["closed_at"] += 1
                what = "fecha de cierre modificada"
            if mode == "rehash":
                b["merkle_root"] = merkle_root([T.txid(t) for t in b["txs"]])
                b["nonce"] = 0
                mine(b)
                what += "; además el atacante recalculó Merkle y RE-MINÓ el bloque"
            c.tampered = True
        node.log("attack", f"ATAQUE: bloque #{idx} alterado en este nodo ({what})")
        report = c.audit()
        return jsonify({"ok": True, "index": idx, "what": what, "audit": report})

    @app.post("/api/attack/forge-vote")
    def attack_forge():
        """Un intruso (fuera del padrón) arma un voto con una firma de anillo
        sobre un anillo donde se coló él mismo y lo presenta con el padrón real."""
        (eid,) = require(body(), "election_id")
        e = node.chain.state.elections.get(eid)
        if not e:
            raise ApiError("elección no encontrada", 404)
        intruder = ec.random_scalar()
        fake_ring = sorted(e["voters"][1:] + [ec.point_hex(ec.scalar_mult(intruder))])
        ctx = bytes.fromhex(eid)
        tx_body = {"election_id": eid, "choice": 0, "key_image": lsag.key_image(intruder, ctx)}
        sig = lsag.sign(T.signing_bytes(T.VOTE, tx_body), fake_ring, intruder, ctx)
        tx = {"type": T.VOTE, "body": tx_body, "auth": {"c0": sig["c0"], "s": sig["s"]}}
        try:
            node.chain.add_transaction(tx)
        except T.TxInvalid as err:
            node.log("reject", f"ATAQUE bloqueado: voto falsificado rechazado ({err})")
            return jsonify({"ok": True, "rejected": True, "reason": str(err)})
        return jsonify({"ok": False, "rejected": False, "reason": "¡el voto falso fue aceptado!"})

    @app.post("/api/attack/fake-block")
    def attack_fake_block():
        """Bloque sin prueba de trabajo suficiente."""
        blk = node.chain.block_template("atacante")
        blk["hash"] = block_hash(blk)
        while int(blk["hash"], 16) < int(blk["target"], 16):
            blk["nonce"] += 1
            blk["hash"] = block_hash(blk)
        try:
            node.chain.add_block(blk)
        except BlockInvalid as err:
            node.log("reject", f"ATAQUE bloqueado: bloque sin PoW rechazado ({err.reason})")
            return jsonify({"ok": True, "rejected": True, "reason": str(err)})
        return jsonify({"ok": False, "rejected": False})

    @app.post("/api/repair")
    def repair():
        removed, err = node.chain.truncate_to_valid()
        node.save()
        node.log("sync", f"Autorreparación: {removed} bloque(s) inválido(s) descartado(s); "
                         f"resincronizando con los pares")
        node.sync_once()
        return jsonify({"ok": True, "removed": removed, "error": err, "height": node.chain.height})

    return app


def main():
    ap = argparse.ArgumentParser(description="Nodo VotoChain")
    ap.add_argument("--port", type=int, default=5001)
    ap.add_argument("--peers", default="")
    ap.add_argument("--data", default=os.path.join(BASE, "data"))
    ap.add_argument("--difficulty-bits", type=int, default=18,
                    help="dificultad inicial en bits (cada bit duplica el trabajo)")
    ap.add_argument("--block-time", type=float, default=6.0, help="segundos objetivo por bloque")
    ap.add_argument("--no-attack-lab", action="store_true",
                    help="desactiva los endpoints /api/attack/* (red que no es de demostración)")
    args = ap.parse_args()

    params = ChainParams(initial_target=1 << (256 - args.difficulty_bits),
                         target_block_ms=int(args.block_time * 1000))
    node = Node(args.port, [p.strip() for p in args.peers.split(",") if p.strip()],
                os.path.join(args.data, f"node_{args.port}"),
                os.path.join(args.data, "wallets"), params, attack_lab=not args.no_attack_lab)
    threading.Thread(target=node.sync_loop, daemon=True).start()
    threading.Thread(target=node.automine_loop, daemon=True).start()
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    print(f"VotoChain {node.node_id} escuchando en {node.url}  (pares: {', '.join(node.peers) or 'ninguno'})")
    create_app(node).run(host="127.0.0.1", port=args.port, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
