"""Pruebas de regresión de la auditoría de código (ver AUDITORIA_IA.md).
Cada prueba lleva el identificador del hallazgo que cubre."""
import copy
import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import ec, shamir  # noqa: E402
from core import transactions as T  # noqa: E402
from core.block import mine  # noqa: E402
from core.chain import Blockchain, BlockInvalid, ChainParams  # noqa: E402
from core.keystore import KeystoreError, WalletStore  # noqa: E402
from node.server import Node, create_app  # noqa: E402

FAST = ChainParams(initial_target=1 << (256 - 8), max_target=1 << (256 - 4),
                   min_target=1 << (256 - 30), target_block_ms=1000, retarget_interval=5)
PW = "clave-segura-1"


def mined_chain(n=2):
    c = Blockchain(FAST)
    for _ in range(n):
        c.add_block(mine(c.block_template("t"))[0])
    return c


class TestChainHardening(unittest.TestCase):
    def test_H05_malformed_peer_chain_is_rejected_not_crash(self):
        c = mined_chain()
        for bad in (None, {}, "x", [], [{"target": "zz"}], [{"target": 5}], [1, 2]):
            ok, why = c.try_replace_chain(bad)
            self.assertFalse(ok)
            self.assertIn("inválida", why)

    def test_H05_non_hex_fields_raise_blockinvalid(self):
        c = mined_chain(1)
        blk, _ = mine(c.block_template("t"))
        for field, value in (("hash", 123), ("prev_hash", "Z" * 64), ("target", None)):
            b = copy.deepcopy(blk)
            b[field] = value
            with self.assertRaises(BlockInvalid):
                c.validate_block(b, c.blocks, c.state)
        with self.assertRaises(BlockInvalid):
            c.add_block("no soy un bloque")

    def test_H10_corrupt_chain_file_does_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "chain.json")
            with open(p, "w", encoding="utf-8") as f:
                f.write("{esto no es json")
            c = Blockchain(FAST)
            err = c.load(p)
            self.assertIn("ilegible", err)
            self.assertEqual(c.height, 0)
            self.assertTrue(os.path.exists(p + ".corrupto"))

    def test_H14_bool_timestamps_rejected(self):
        k = ec.random_scalar()
        ring = sorted(ec.point_hex(ec.scalar_mult(ec.random_scalar())) for _ in range(2))
        tx = T.make_election(k, "t", ["a", "b"], ring)
        tx["body"]["created_at"] = True
        with self.assertRaisesRegex(T.TxInvalid, "created_at"):
            T.check_stateless(tx)


class TestKeystoreHardening(unittest.TestCase):
    def test_H06_kdf_params_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            ws = WalletStore(d)
            ws.create("ana", PW)
            p = os.path.join(d, "ana.json")
            for n in (2 ** 30, 2 ** 10, 3000):
                with open(p, encoding="utf-8") as f:
                    doc = json.load(f)
                doc["kdf"]["n"] = n
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(doc, f)
                with self.assertRaisesRegex(KeystoreError, "scrypt"):
                    ws.unlock("ana", PW)

    def test_H07_concurrent_create_never_overwrites(self):
        with tempfile.TemporaryDirectory() as d:
            stores = [WalletStore(d) for _ in range(4)]      # como 4 procesos distintos
            results = []

            def create(ws):
                try:
                    results.append(ws.create("mismo", PW)["address"])
                except KeystoreError:
                    results.append(None)

            threads = [threading.Thread(target=create, args=(ws,)) for ws in stores]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            winners = [r for r in results if r]
            self.assertEqual(len(winners), 1)
            self.assertEqual(WalletStore(d).public("mismo")["address"], winners[0])
            self.assertEqual([f for f in os.listdir(d) if f.endswith(".tmp")], [])


class TestShamirHardening(unittest.TestCase):
    def test_H11_bad_share_with_valid_checksum_is_skipped(self):
        secret = os.urandom(64)
        shares = shamir.split_secret_bytes(secret, "vcx", 3, 5)
        addr, t, x, y = shamir.decode_share(shares[0])
        forged = shamir.encode_share(addr, t, x, (y + 1) % shamir.Q)   # checksum recalculado
        ok = lambda a, raw: raw == secret                              # noqa: E731
        _, rec = shamir.recover_secret_bytes([forged] + shares[1:4], 64, verify=ok)
        self.assertEqual(rec, secret)

    def test_H12_duplicates_and_zero_index(self):
        shares = shamir.split_secret_bytes(os.urandom(64), "vcx", 3, 5)
        with self.assertRaisesRegex(shamir.ShamirError, "distintas"):
            shamir.recover_secret_bytes([shares[0], shares[0], shares[1]], 64)
        addr, t, _, y = shamir.decode_share(shares[0])
        body = f"{shamir.PREFIX}:{addr}:{t}:0:{format(y, 'x')}"
        with self.assertRaisesRegex(shamir.ShamirError, "rango"):
            shamir.decode_share(f"{body}:{shamir._checksum(body)}")


class TestNodeApi(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.node = Node(5999, ["http://127.0.0.1:5998"], os.path.join(self.tmp.name, "n"),
                         os.path.join(self.tmp.name, "w"), FAST)
        self.app = create_app(self.node)
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def test_H01_cors_rejects_foreign_origin(self):
        r = self.client.post("/api/wallets", json={"name": "x", "password": PW},
                             headers={"Origin": "https://sitio-malicioso.example"})
        self.assertEqual(r.status_code, 403)
        self.assertNotIn("Access-Control-Allow-Origin", r.headers)
        r = self.client.get("/api/status", headers={"Origin": "http://localhost:5998"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["Access-Control-Allow-Origin"], "http://localhost:5998")

    def test_H02_origin_field_cannot_trigger_ssrf(self):
        called = []
        self.node.pull_chain = lambda url: called.append(url)
        blk = Blockchain(FAST).block_template("x")
        blk["prev_hash"] = "ab" * 32                      # padre desconocido
        r = self.client.post("/api/block", json={"block": blk, "origin": "http://169.254.169.254"})
        self.assertEqual(r.get_json()["status"], "unknown_parent")
        threading.Event().wait(0.2)
        self.assertEqual(called, [])

    def test_H04_body_size_limit(self):
        r = self.client.post("/api/tx", data=b"x" * (5 * 1024 * 1024),
                             headers={"Content-Type": "application/json"})
        self.assertEqual(r.status_code, 413)

    def test_H03_password_bruteforce_is_throttled(self):
        self.client.post("/api/wallets", json={"name": "ana", "password": PW})
        codes = [self.client.post("/api/shamir/split", json={"wallet": "ana", "password": f"mala-{i}-xx"}).status_code
                 for i in range(6)]
        self.assertEqual(codes[:5], [401] * 5)
        self.assertEqual(codes[5], 429)
        r = self.client.post("/api/shamir/split", json={"wallet": "ana", "password": PW})
        self.assertEqual(r.status_code, 429)                 # ni la correcta durante el bloqueo

    def test_H15_bad_params_give_400_not_500(self):
        self.assertEqual(self.client.get("/api/blocks?limit=abc").status_code, 200)
        self.client.post("/api/wallets", json={"name": "ana", "password": PW})
        r = self.client.post("/api/shamir/split", json={"wallet": "ana", "password": PW, "t": "tres"})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/elections", json={"wallet": "ana", "password": PW, "title": "x",
                                                     "options": ["a", "b"], "voter_pubkeys": 7})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/block", json={"block": "nada"})
        self.assertEqual(r.status_code, 400)

    def test_H09_peer_sending_invalid_chain_is_banned(self):
        peer = "http://127.0.0.1:5998"
        bad = copy.deepcopy(self.node.chain.blocks) + [{"target": "f" * 64, "index": 1}]
        calls = []

        def fake_http(method, url, payload=None):
            calls.append(url)
            return {"blocks": bad}

        self.node._http = fake_http
        self.assertFalse(self.node.pull_chain(peer))
        self.assertGreater(self.node.banned.get(peer, 0), 0)
        self.assertFalse(self.node.pull_chain(peer))           # ignorado: no vuelve a descargar
        self.assertEqual(len(calls), 1)

    def test_same_pending_vote_reported_as_double_vote(self):
        for n in ("auth", "ana", "beto"):
            self.client.post("/api/wallets", json={"name": n, "password": PW})
        r = self.client.post("/api/elections", json={"wallet": "auth", "password": PW, "title": "t",
                                                     "options": ["a", "b"], "voter_wallets": ["ana", "beto"]})
        eid = r.get_json()["election_id"]
        self.node.chain.add_block(mine(self.node.chain.block_template("t"))[0])
        vote = {"wallet": "ana", "password": PW, "choice": 1}
        self.assertEqual(self.client.post(f"/api/elections/{eid}/vote", json=vote).status_code, 200)
        r = self.client.post(f"/api/elections/{eid}/vote", json=vote)      # mismo voto, aún pendiente
        self.assertEqual(r.status_code, 400)
        self.assertIn("DOBLE VOTO", r.get_json()["error"])

    def test_H16_attack_lab_can_be_disabled(self):
        self.node.attack_lab = False
        self.assertEqual(self.client.post("/api/attack/fake-block", json={}).status_code, 403)


if __name__ == "__main__":
    unittest.main()
