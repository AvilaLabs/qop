#!/usr/bin/env python3
"""Differential test: the QOP node against the independent reference validator (reference/python/qop_ref.py, written from the
spec alone) and, when QOP_RUST_BIN is set, the clean-room Rust verifier (reference/rust/). Honest transactions of every QOP kind are mutated at random (bytes of the witness only); each result is
judged by node consensus (generateblock) and by the reference. Every verdict must agree.
Seed and case count come from QOP_DIFF_SEED / QOP_DIFF_N."""
import json
import os
import random
import subprocess
import sys

sys.path.insert(0, os.environ.get("QOP_REF_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reference", "python")))
import qop_ref  # noqa: E402

from qop_util import (LEAF_TS, OP_CHECKSIGQOP, Address, ScriptKey, SparseScriptKey, TXWIDE, branch, keypath_msg, leaf_hash, new_tx, program_spk,  # noqa: E402
                       tagged, th, txwide_msg)
from test_framework.crypto.secp256k1 import G  # noqa: E402
from test_framework.key import sign_schnorr  # noqa: E402
from test_framework.script import CScript, CScriptOp, OP_2, OP_ADD, OP_CHECKSIGVERIFY, OP_FROMALTSTACK, OP_NUMEQUAL, OP_TOALTSTACK, TaprootSignatureHash  # noqa: E402
from test_framework.blocktools import COINBASE_MATURITY  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.util import assert_equal  # noqa: E402


class QOPDiff(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    COIN_VALUE = 1_000_000

    def setup_pool(self):
        """Consolidate 300 mature coinbases into one anyone-can-spend output. Funding each coin from its own coinbase
        ran regtest's subsidy (halving every 150 blocks) down to zero near 5,000 cases, which gave zero-value coins."""
        node = self.nodes[0]
        hashes = self.generatetodescriptor(node, COINBASE_MATURITY + 300, "raw(51)")[:300]
        tx = CTransaction()
        tx.version = 2
        total = 0
        for h in hashes:
            cb = node.getblock(h, 2)["tx"][0]
            tx.vin.append(CTxIn(COutPoint(int(cb["txid"], 16), 0)))
            total += int(round(cb["vout"][0]["value"] * 100_000_000))
        self.chg_val = total - 1_000_000
        tx.vout = [CTxOut(self.chg_val, b"\x51")]
        self.generateblock(node, "raw(51)", [tx.serialize().hex()])
        self.chg = COutPoint(tx.txid_int, 0)

    def fund(self, spk, k):
        """k coins of COIN_VALUE paying spk, in one transaction from the pool."""
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(self.chg)]
        tx.vout = [CTxOut(self.COIN_VALUE, spk) for _ in range(k)]
        self.chg_val -= k * self.COIN_VALUE
        assert self.chg_val > 0
        tx.vout.append(CTxOut(self.chg_val, b"\x51"))
        self.generateblock(self.nodes[0], "raw(51)", [tx.serialize().hex()])
        t = tx.txid_int
        self.chg = COutPoint(t, k)
        return [(COutPoint(t, i), tx.vout[i]) for i in range(k)]

    def run_test(self):
        node = self.nodes[0]
        seed = int(os.environ.get("QOP_DIFF_SEED", "1")); n_cases = int(os.environ.get("QOP_DIFF_N", "300"))
        rng = random.Random(seed)
        self.log.info(f"seed {seed}, {n_cases} cases")
        addrs = [Address(b"diff %d" % i, tree_h=(2 if i % 3 == 2 else None)) for i in range(6)]
        CHK = CScriptOp(OP_CHECKSIGQOP)
        K1, K2, K3, KT = ScriptKey(b"d k1"), ScriptKey(b"d k2"), ScriptKey(b"d k3"), ScriptKey(b"d kt", tree_h=2)
        x = th(b"d hyb", b"x"); X = (x * G).to_bytes_xonly()
        KS = SparseScriptKey(b"d tall", 22, 0x2c1a5)
        scripts = {"S1": CScript([K1.pub, CHK]), "ST": CScript([KT.pub, CHK]),
                   "S23": CScript([K1.pub, CHK, OP_TOALTSTACK, K2.pub, CHK, OP_FROMALTSTACK, OP_ADD, OP_TOALTSTACK,
                                   K3.pub, CHK, OP_FROMALTSTACK, OP_ADD, OP_2, OP_NUMEQUAL]),
                   "SH": CScript([X, OP_CHECKSIGVERIFY, K2.pub, CHK]),
                   "SS": CScript([KS.pub, CHK])}
        ssib = {k: tagged(b"d sib", k.encode()) for k in scripts}
        sspk = {k: program_spk(branch(leaf_hash(LEAF_TS, bytes(s)), ssib[k])) for k, s in scripts.items()}
        n_s = 2 * (n_cases // 10 + 4)
        self.setup_pool()
        pool = {i: self.fund(a.spk, 3 * (n_cases // 6 + 4)) for i, a in enumerate(addrs)}
        for k in scripts:
            pool[k] = self.fund(sspk[k], n_s)
        self.generatetodescriptor(node, COINBASE_MATURITY, "raw(51)")

        kinds = ["E", "E01", "E81", "W", "W81", "Wslot1", "txwideW", "txwideE"]

        def build(kind, a, cs):
            if kind.startswith("txwide"):
                tx = new_tx(cs, 40_000); spent = [c[1] for c in cs]
                for k in range(1, len(cs)):
                    tx.wit.vtxinwit[k].scriptWitness.stack = [b"\x04"]
                m = txwide_msg(tx, spent)
                tx.wit.vtxinwit[0].scriptWitness.stack = a.w_witness(m, TXWIDE) if kind == "txwideW" else a.e_witness(m, TXWIDE)
                return tx
            tx = new_tx(cs[:1], 30_000)
            ht = {"E01": 0x01, "E81": 0x81, "W81": 0x81}.get(kind)
            m = keypath_msg(tx, [cs[0][1]], 0, ht or 0)
            if kind.startswith("E"):
                tx.wit.vtxinwit[0].scriptWitness.stack = a.e_witness(m, ht)
            else:
                tx.wit.vtxinwit[0].scriptWitness.stack = a.w_witness(m, ht, j=rng.randrange(4) if kind == "Wslot1" else 0)
            return tx

        def build_script(kind, coin):
            s = scripts[kind]; tx = new_tx([coin], 30_000)
            ht = rng.choice([None, None, 0x01, 0x81])
            m = TaprootSignatureHash(tx, [coin[1]], ht or 0, 0, scriptpath=True, leaf_script=s, leaf_ver=LEAF_TS, codeseparator_pos=0xffffffff)
            if kind == "S1":
                items = K1.sig_path(m, ht)
            elif kind == "ST":
                items = KT.sig_path(m, ht, j=rng.randrange(4))
            elif kind == "SS":
                items = KS.sig_path(m, ht)
            elif kind == "S23":
                signers = rng.sample([0, 1, 2], 2); keys = [K1, K2, K3]
                items = []
                for idx in (2, 1, 0):
                    items += keys[idx].sig_path(m, ht) if idx in signers else [b"", b""]
            else:
                sig = sign_schnorr(x.to_bytes(32, "big"), m) + (bytes([ht]) if ht else b"")
                items = K2.sig_path(m, ht) + [sig]
            tx.wit.vtxinwit[0].scriptWitness.stack = items + [bytes(s), bytes([LEAF_TS | 1]) + ssib[kind]]
            return tx

        def mutate(tx):
            k = rng.randrange(len(tx.wit.vtxinwit)); st = tx.wit.vtxinwit[k].scriptWitness.stack
            op = rng.choice(["flip", "flip", "flip", "trunc", "extend", "drop", "insert04", "swap", "ctrlbyte", "hashtype", "none"])
            if op == "flip" and st:
                j = rng.randrange(len(st))
                if st[j]:
                    b = bytearray(st[j]); p = rng.randrange(len(b)); b[p] ^= 1 << rng.randrange(8); st[j] = bytes(b)
            elif op == "trunc" and st:
                j = rng.randrange(len(st)); st[j] = st[j][:-1]
            elif op == "extend" and st:
                j = rng.randrange(len(st)); st[j] = st[j] + bytes([rng.randrange(256)])
            elif op == "drop" and st:
                del st[rng.randrange(len(st))]
            elif op == "insert04":
                st.insert(rng.randrange(len(st) + 1), b"\x04")
            elif op == "swap" and len(st) >= 2:
                i, j = rng.sample(range(len(st)), 2); st[i], st[j] = st[j], st[i]
            elif op == "ctrlbyte" and st:
                c = bytearray(st[-1])
                if c:
                    c[0] = rng.choice([0xe2, 0xe3, 0xe4, 0xe5, 0xc1, 0xc0, 0xe7, rng.randrange(256)]); st[-1] = bytes(c)
            elif op == "hashtype" and st and len(st[0]) in (64, 65, 266, 267):
                base = 64 if len(st[0]) in (64, 65) else 266
                st[0] = st[0][:base] + bytes([rng.choice([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x81, 0x82, 0x83, 0x84])])
            return op

        rust_bin = os.environ.get("QOP_RUST_BIN")   # third implementation (reference/rust), optional

        def rust_valid(tx, spent_ref):
            spent = json.dumps([{"amount": a, "script_pubkey": s.hex()} for a, s in spent_ref])
            out = subprocess.run([rust_bin, "--case", tx.serialize().hex(), spent], capture_output=True, text=True, timeout=60)
            return json.loads(out.stdout.strip().splitlines()[-1])["valid"]

        agree = disagree = valid_n = 0
        by_kind = {}
        bad = []
        for case in range(n_cases):
            if rng.random() < 0.4:
                kind = rng.choice(list(scripts)); ai = kind
                cs = [pool[ai].pop()]
                tx = build_script(kind, cs[0])
            else:
                ai = rng.randrange(len(addrs)); a = addrs[ai]
                kind = rng.choice([k for k in kinds if not (k == "Wslot1" and not a.tree_h)])
                need = 3 if kind.startswith("txwide") else 1
                cs = [pool[ai].pop() for _ in range(need)]
                tx = build(kind, a, cs)
            op = mutate(tx) if rng.random() < 0.85 else "none"
            spent_ref = [(c[1].nValue, bytes(c[1].scriptPubKey)) for c in cs[:len(tx.vin)]]
            ref_ok = qop_ref.validate_tx(qop_ref.parse_tx(tx.serialize()), spent_ref)["valid"]
            if rust_bin and rust_valid(tx, spent_ref) != ref_ok:
                ref_ok = None                     # the two independent validators disagree: counted as a disagreement
            try:
                self.generateblock(node, "raw(51)", [tx.serialize().hex()])
                node_ok = True
            except Exception:
                node_ok = False
            if not node_ok:                       # coins not spent: return them to the pool
                pool[ai].extend(cs)
            valid_n += node_ok
            by_kind.setdefault(kind, [0, 0]); by_kind[kind][0] += 1; by_kind[kind][1] += node_ok
            if node_ok == ref_ok:
                agree += 1
            else:
                disagree += 1; bad.append((case, kind, op, node_ok, ref_ok, tx.serialize().hex()))
        self.log.info(f"cases {n_cases}: agree {agree}, disagree {disagree}; valid by the node {valid_n}")
        self.log.info("by kind (cases, valid): " + ", ".join(f"{k} {v[0]}/{v[1]}" for k, v in sorted(by_kind.items())))
        for b in bad[:10]:
            self.log.info(f"DISAGREE case {b[0]} kind {b[1]} mutation {b[2]}: node {b[3]} ref {b[4]} tx {b[5][:200]}")
        assert_equal(disagree, 0)


if __name__ == "__main__":
    QOPDiff(__file__).main()
