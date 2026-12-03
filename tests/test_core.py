"""Pruebas de la lógica de VotoChain.  Ejecutar:  py -m unittest -v"""
import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import ec, lsag, merkle, shamir, signatures  # noqa: E402
from core import transactions as T  # noqa: E402
from core.block import block_hash, mine  # noqa: E402
from core.chain import Blockchain, BlockInvalid, ChainParams  # noqa: E402
from core.keystore import (KeystoreError, Secrets, WalletStore,  # noqa: E402
                           WrongPassword)

FAST = ChainParams(initial_target=1 << (256 - 8), max_target=1 << (256 - 4),
                   min_target=1 << (256 - 30), target_block_ms=1000, retarget_interval=5)


def read_json(p):
    import json
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def write_json(p, data):
    import json
    with open(p, "w", encoding="utf-8") as f:
        json.dump(data, f)


def mine_next(chain, miner="test"):
    blk, _ = mine(chain.block_template(miner))
    return blk


class TestEC(unittest.TestCase):
    def test_generator_order(self):
        self.assertTrue(ec.is_on_curve(ec.G))
        self.assertIsNone(ec.scalar_mult(ec.N, ec.G))

    def test_add_matches_mult(self):
        self.assertEqual(ec.point_add(ec.G, ec.G), ec.scalar_mult(2))
        a, b = 12345, 67890
        self.assertEqual(ec.point_add(ec.scalar_mult(a), ec.scalar_mult(b)), ec.scalar_mult(a + b))

    def test_encode_roundtrip_and_invalid(self):
        p = ec.scalar_mult(ec.random_scalar())
        self.assertEqual(ec.decode_point(ec.encode_point(p)), p)
        with self.assertRaises(ec.InvalidPoint):
            ec.decode_point(b"\x02" + (5).to_bytes(32, "big"))  # x=5 no está en la curva

    def test_known_vector(self):
        # 2G de secp256k1 (vector público conocido)
        self.assertEqual(format(ec.scalar_mult(2)[0], "x"),
                         "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")


class TestLSAG(unittest.TestCase):
    def setUp(self):
        self.keys = [ec.random_scalar() for _ in range(5)]
        self.ring = sorted(ec.point_hex(ec.scalar_mult(k)) for k in self.keys)
        self.ctx = bytes(32)

    def test_sign_verify_every_position(self):
        for k in self.keys:
            sig = lsag.sign(b"voto", self.ring, k, self.ctx)
            self.assertTrue(lsag.verify(b"voto", self.ring, sig, self.ctx))

    def test_rejects_tampering(self):
        sig = lsag.sign(b"voto A", self.ring, self.keys[0], self.ctx)
        self.assertFalse(lsag.verify(b"voto B", self.ring, sig, self.ctx))
        bad = copy.deepcopy(sig)
        bad["s"][2] = format((int(bad["s"][2], 16) + 1) % ec.N, "064x")
        self.assertFalse(lsag.verify(b"voto A", self.ring, bad, self.ctx))
        other_ring = sorted(self.ring[:4] + [ec.point_hex(ec.scalar_mult(ec.random_scalar()))])
        self.assertFalse(lsag.verify(b"voto A", other_ring, sig, self.ctx))
        self.assertFalse(lsag.verify(b"voto A", self.ring, sig, b"\x01" * 32))

    def test_non_member_cannot_sign(self):
        with self.assertRaises(lsag.RingSignatureError):
            lsag.sign(b"x", self.ring, ec.random_scalar(), self.ctx)

    def test_linkability(self):
        a = lsag.sign(b"m1", self.ring, self.keys[1], self.ctx)
        b = lsag.sign(b"m2", self.ring, self.keys[1], self.ctx)
        c = lsag.sign(b"m1", self.ring, self.keys[2], self.ctx)
        self.assertTrue(lsag.linked(a, b))
        self.assertFalse(lsag.linked(a, c))
        # contexto distinto (otra elección) => imagen distinta: no enlazable
        d = lsag.sign(b"m1", self.ring, self.keys[1], b"\x07" * 32)
        self.assertFalse(lsag.linked(a, d))

    def test_rejects_noncanonical_scalar(self):
        sig = lsag.sign(b"m", self.ring, self.keys[0], self.ctx)
        sig["c0"] = format(int(sig["c0"], 16) + ec.N, "x")
        self.assertFalse(lsag.verify(b"m", self.ring, sig, self.ctx))


class TestECDSA(unittest.TestCase):
    def test_sign_verify(self):
        k = ec.random_scalar()
        pub = signatures.public_key_hex(k)
        s = signatures.sign(k, b"hola")
        self.assertTrue(signatures.verify(pub, b"hola", s))
        self.assertFalse(signatures.verify(pub, b"Hola", s))
        r, sv = int(s[:64], 16), int(s[64:], 16)
        high_s = format(r, "064x") + format(ec.N - sv, "064x")
        self.assertFalse(signatures.verify(pub, b"hola", high_s))  # maleabilidad rechazada


class TestKeystore(unittest.TestCase):
    def test_encrypt_decrypt(self):
        with tempfile.TemporaryDirectory() as d:
            ws = WalletStore(d)
            info = ws.create("ana", "contraseña-segura")
            with open(os.path.join(d, "ana.json"), encoding="utf-8") as f:
                raw = f.read()
            sec = ws.unlock("ana", "contraseña-segura")
            self.assertNotIn(format(sec.sign, "064x"), raw)   # nunca en texto plano
            self.assertNotIn(format(sec.vote, "064x"), raw)
            self.assertEqual(signatures.public_key_hex(sec.sign), info["sign_pub"])
            with self.assertRaises(WrongPassword):
                ws.unlock("ana", "otra-contraseña")
            with self.assertRaises(KeystoreError):
                ws.create("bob", "corta")

    def test_tampered_metadata_detected(self):
        with tempfile.TemporaryDirectory() as d:
            ws = WalletStore(d)
            ws.create("ana", "contraseña-segura")
            p = os.path.join(d, "ana.json")
            doc = read_json(p)
            doc["vote_pub"] = ec.point_hex(ec.scalar_mult(5))
            write_json(p, doc)
            with self.assertRaises(WrongPassword):
                ws.unlock("ana", "contraseña-segura")


class TestShamir(unittest.TestCase):
    def test_split_recover(self):
        secret = os.urandom(64)
        shares = shamir.split_secret_bytes(secret, "vcabc", 3, 5)
        for combo in ([0, 1, 2], [4, 2, 0], [1, 3, 4]):
            addr, rec = shamir.recover_secret_bytes([shares[i] for i in combo], 64)
            self.assertEqual(rec, secret)
            self.assertEqual(addr, "vcabc")

    def test_insufficient_and_corrupt(self):
        shares = shamir.split_secret_bytes(os.urandom(64), "vcabc", 3, 5)
        with self.assertRaises(shamir.ShamirError):
            shamir.recover_secret_bytes(shares[:2], 64)
        bad = shares[0][:-12] + ("0" if shares[0][-12] != "0" else "1") + shares[0][-11:]
        with self.assertRaises(shamir.ShamirError):
            shamir.recover_secret_bytes([bad] + shares[1:3], 64)

    def test_threshold_minus_one_gives_wrong_secret(self):
        # con t-1 partes, interpolar da un valor sin relación con el secreto
        pts = shamir.split_int(42, 3, 5)
        self.assertNotEqual(shamir.recover_int(pts[:2]), 42)
        self.assertEqual(shamir.recover_int(pts[:3]), 42)


class TestMerkle(unittest.TestCase):
    def test_proofs(self):
        ids = [os.urandom(32).hex() for _ in range(7)]
        root = merkle.merkle_root(ids)
        for i, t in enumerate(ids):
            self.assertTrue(merkle.verify_proof(t, merkle.merkle_proof(ids, i), root))
        self.assertFalse(merkle.verify_proof(os.urandom(32).hex(), merkle.merkle_proof(ids, 0), root))


class TestChain(unittest.TestCase):
    def setUp(self):
        self.chain = Blockchain(FAST)
        self.auth = ec.random_scalar()
        self.voters = [ec.random_scalar() for _ in range(4)]
        self.ring = sorted(ec.point_hex(ec.scalar_mult(v)) for v in self.voters)
        self.elec = T.make_election(self.auth, "Consejo", ["Sí", "No"], self.ring)
        self.eid = T.txid(self.elec)
        self.chain.add_transaction(self.elec)
        self.assertEqual(self.chain.add_block(mine_next(self.chain)), "appended")

    def vote(self, i, choice):
        return T.make_vote(self.voters[i], self.eid, self.ring, choice)

    def test_full_flow_and_tally(self):
        for i, c in enumerate([0, 0, 1]):
            self.chain.add_transaction(self.vote(i, c))
        self.chain.add_block(mine_next(self.chain))
        self.chain.add_transaction(T.make_close(self.auth, self.eid))
        self.chain.add_block(mine_next(self.chain))
        e = self.chain.state.elections[self.eid]
        self.assertTrue(e["closed"])
        self.assertEqual(e["tally"], [2, 1])
        self.chain.validate_chain(self.chain.blocks)

    def test_double_vote_rejected(self):
        self.chain.add_transaction(self.vote(0, 0))
        with self.assertRaisesRegex(T.TxInvalid, "DOBLE VOTO"):
            self.chain.add_transaction(self.vote(0, 1))           # en el mempool
        self.chain.add_block(mine_next(self.chain))
        with self.assertRaisesRegex(T.TxInvalid, "DOBLE VOTO"):
            self.chain.add_transaction(self.vote(0, 1))           # ya en la cadena
        with self.assertRaisesRegex(T.TxInvalid, "DOBLE VOTO"):
            self.chain.add_transaction(self.vote(0, 0))           # la misma papeleta: mismo txid

    def test_outsider_and_forged_vote_rejected(self):
        outsider = ec.random_scalar()
        with self.assertRaises(lsag.RingSignatureError):
            T.make_vote(outsider, self.eid, self.ring, 0)
        v = self.vote(1, 0)
        v["body"]["choice"] = 1                                   # alterar el voto firmado
        with self.assertRaisesRegex(T.TxInvalid, "anillo"):
            self.chain.add_transaction(v)

    def test_only_authority_closes(self):
        with self.assertRaisesRegex(T.TxInvalid, "autoridad"):
            self.chain.add_transaction(T.make_close(ec.random_scalar(), self.eid))
        tx = T.make_close(self.auth, self.eid)
        tx["body"]["nonce"] = "ff"                                # firma ya no corresponde
        with self.assertRaisesRegex(T.TxInvalid, "ECDSA"):
            self.chain.add_transaction(tx)

    def test_vote_after_close_rejected(self):
        self.chain.add_transaction(T.make_close(self.auth, self.eid))
        self.chain.add_block(mine_next(self.chain))
        with self.assertRaisesRegex(T.TxInvalid, "cerrada"):
            self.chain.add_transaction(self.vote(2, 0))

    def test_tampered_block_detected(self):
        self.chain.add_transaction(self.vote(0, 0))
        self.chain.add_block(mine_next(self.chain))
        self.chain.add_block(mine_next(self.chain))
        blocks = copy.deepcopy(self.chain.blocks)
        blocks[2]["txs"][0]["body"]["choice"] = 1
        with self.assertRaises(BlockInvalid):
            self.chain.validate_chain(blocks)
        # aun re-minando el bloque alterado, se rompe el enlace con el siguiente
        b = blocks[2]
        from core.merkle import merkle_root
        b["merkle_root"] = merkle_root([T.txid(t) for t in b["txs"]])
        b["nonce"] = 0
        mined, _ = mine(b)
        with self.assertRaisesRegex(BlockInvalid, "anillo|enlace"):
            self.chain.validate_chain(blocks)
        self.assertNotEqual(mined["hash"], self.chain.blocks[2]["hash"])

    def test_bad_pow_rejected(self):
        blk = self.chain.block_template("x")
        blk["hash"] = block_hash(blk)
        while int(blk["hash"], 16) < int(blk["target"], 16):    # forzar un hash que NO cumple
            blk["nonce"] += 1
            blk["hash"] = block_hash(blk)
        with self.assertRaisesRegex(BlockInvalid, "trabajo"):
            self.chain.add_block(blk)

    def test_fork_resolution_most_work(self):
        a = self.chain
        b = Blockchain(FAST)
        b.try_replace_chain(copy.deepcopy(a.blocks))              # misma base
        orphan_id = a.add_transaction(self.vote(0, 0))
        a.add_block(mine_next(a, "A"))                            # rama A: 1 bloque
        b.add_transaction(self.vote(1, 1))
        for _ in range(3):
            b.add_block(mine_next(b, "B"))                        # rama B: 3 bloques
        ok, why = a.try_replace_chain(copy.deepcopy(b.blocks))
        self.assertTrue(ok, why)
        self.assertEqual(a.tip["hash"], b.tip["hash"])
        self.assertIn(orphan_id, a.mempool)                       # el voto huérfano regresó
        ok, _ = b.try_replace_chain(copy.deepcopy(a.blocks[:2]))  # menos trabajo: se rechaza
        self.assertFalse(ok)

    def test_receipt_proof(self):
        v = self.vote(3, 1)
        tid = self.chain.add_transaction(v)
        self.chain.add_block(mine_next(self.chain))
        r = self.chain.find_tx(tid)
        self.assertTrue(merkle.verify_proof(tid, r["proof"], r["merkle_root"]))

    def test_difficulty_retarget(self):
        for _ in range(12):
            self.chain.add_block(mine_next(self.chain))
        self.chain.validate_chain(self.chain.blocks)
        targets = {b["target"] for b in self.chain.blocks}
        self.assertGreater(len(targets), 1)                       # hubo reajuste

    def test_persistence_roundtrip_and_corruption(self):
        self.chain.add_transaction(self.vote(0, 1))
        self.chain.add_block(mine_next(self.chain))
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.json")
            self.chain.save(p)
            c2 = Blockchain(FAST)
            self.assertIsNone(c2.load(p))
            self.assertEqual(c2.tip["hash"], self.chain.tip["hash"])
            data = read_json(p)
            data["blocks"][2]["txs"][0]["body"]["choice"] = 0
            write_json(p, data)
            c3 = Blockchain(FAST)
            self.assertIsNotNone(c3.load(p))                      # detecta y recorta
            self.assertEqual(c3.height, 1)


if __name__ == "__main__":
    unittest.main()
