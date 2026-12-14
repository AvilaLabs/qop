#!/usr/bin/env python3
"""Differential test: the QOP node against the independent reference validator (reference/python/qop_ref.py, written from the
spec alone) and, when QOP_RUST_BIN is set, the clean-room Rust verifier (reference/rust/). Honest transactions of every QOP kind are mutated at random (bytes of the witness only); each result is
judged by node consensus (generateblock) and by the reference. Every verdict must agree.
Dated-form spends (spec 3.2.1) are in the mix: single and 0x04-lead-plus-followers, spent coins created at T - 102 .. T - 98 and spends at heights T - 2 .. T + 2 for the day
signed for (T = 144 t), every item of the dated witness mutated (bytes only; each dated signature takes a day key of its own, trees from QOP_DATED_CACHE).
Seed and case count come from QOP_DIFF_SEED / QOP_DIFF_N."""
import hashlib
import json
import os
import random
import subprocess
import sys
import time

sys.path.insert(0, os.environ.get("QOP_REF_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reference", "python")))
import qop_ref  # noqa: E402
import qop_sign  # noqa: E402

from qop_util import (mutate_dated, LEAF_TS, OP_CHECKSIGQOP, Address, ScriptKey, SparseScriptKey, TXWIDE, branch, keypath_msg, leaf_hash, new_tx, program_spk,  # noqa: E402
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
        self.t_base = int(time.time())
        self.tick()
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
        self.tick()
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
        self.tick()
        self.generateblock(self.nodes[0], "raw(51)", [tx.serialize().hex()])
        t = tx.txid_int
        self.chg = COutPoint(t, k)
        for i in range(k):
            self.hmap[(t, i)] = self.nodes[0].getblockcount()
        return [(COutPoint(t, i), tx.vout[i]) for i in range(k)]

    def tick(self):
        """Mock time runs ahead of the chain, so tens of thousands of blocks stay inside the two-hour future limit."""
        self.nodes[0].setmocktime(self.t_base + 3 * self.nodes[0].getblockcount())

    def mine_to(self, height):
        node = self.nodes[0]
        if height > node.getblockcount():
            self.tick()
            self.generatetodescriptor(node, height - node.getblockcount(), "raw(51)", sync_fun=self.no_op)

    def run_test(self):
        node = self.nodes[0]
        seed = int(os.environ.get("QOP_DIFF_SEED", "1")); n_cases = int(os.environ.get("QOP_DIFF_N", "300"))
        rng = random.Random(seed)
        self.hmap = {}
        self.t_base = int(time.time())
        # dated addresses with trees in the cache (the dated functional test's and the host vectors' honest base); their days
        # below 24 are taken there, so this test signs at day 24 and later (horizon 144 t, B0 = 0 on this chain)
        sk_hv = int.from_bytes(hashlib.sha256(b"host-vec-sk-dated-form").digest(), "big") % (2 ** 255) + 1
        DADDR = [qop_sign.Address(0x7ea1, b"dated functional test", 2), qop_sign.Address(sk_hv, b"host-vec-seed-dated-form", 2)]
        day_used = set()
        win = [0]
        self.log.info(f"seed {seed}, {n_cases} cases")
        addrs = [Address(b"diff %d" % i, tree_h=(2 if i % 3 == 2 else 1)) for i in range(6)]
        CHK = CScriptOp(OP_CHECKSIGQOP)
        x = th(b"d hyb", b"x"); X = (x * G).to_bytes_xonly()
        self.setup_pool()
        pool = {i: self.fund(a.spk, 3 * (n_cases // 6 + 4)) for i, a in enumerate(addrs)}

        def make_script(kind, i):
            """A script spend signs with keys that exist for this case alone (a one-time key signs one message once)."""
            K1, K2, K3 = (ScriptKey(b"d k%d %d" % (n, i)) for n in (1, 2, 3))
            KT = ScriptKey(b"d kt %d" % i, tree_h=2); KS = SparseScriptKey(b"d tall %d" % i, 22, 0x2c1a5)
            scripts = {"S1": CScript([K1.pub, CHK]), "ST": CScript([KT.pub, CHK]),
                       "S23": CScript([K1.pub, CHK, OP_TOALTSTACK, K2.pub, CHK, OP_FROMALTSTACK, OP_ADD, OP_TOALTSTACK,
                                       K3.pub, CHK, OP_FROMALTSTACK, OP_ADD, OP_2, OP_NUMEQUAL]),
                       "SH": CScript([X, OP_CHECKSIGVERIFY, K2.pub, CHK]),
                       "SS": CScript([KS.pub, CHK])}
            sc = scripts[kind]
            sib = tagged(b"d sib", kind.encode() + b"%d" % i)
            spk = program_spk(branch(leaf_hash(LEAF_TS, bytes(sc)), sib))
            return dict(script=sc, sib=sib, spk=spk, K1=K1, K2=K2, K3=K3, KT=KT, KS=KS)

        self.generatetodescriptor(node, COINBASE_MATURITY, "raw(51)")
        script_kinds = ["S1", "ST", "S23", "SH", "SS"]

        kinds = ["E", "E01", "E81", "W", "W81", "Wslot1", "txwideW", "txwideE"]

        def plan_dated(nco):
            """Fund nco coins of one dated address at heights T-102 .. T-98 (T - 100 and 1 either side of the coin bound -2..+2) for a
            fresh day key, then take the chain to a height S in T-2 .. T+2 so that the spend (the next block) is S.
            Returns (address index, day, coins)."""
            tip = node.getblockcount()
            ai = rng.choice([0, 1])
            T = 144 * max(24, -(-(tip + 103) // 144))
            while (ai, T // 144) in day_used:
                T += 144
            day_used.add((ai, T // 144))
            offs = (-2, -1, 0, 1, 2)
            if rng.random() < 0.5:                   # every coin at T - 100 or below, the spend at T or above: the honest spend is valid
                ds = sorted(rng.choices((-2, -1, 0), k=nco)); S = T + rng.choice((0, 1, 2))
            else:
                ds = sorted(rng.choices(offs, [30, 40, 12, 11, 7], k=nco)); S = T + rng.choice((-2, -1, 0, 1, 2))
            cs = []
            for d in sorted(set(ds)):
                self.mine_to(T - 100 + d - 1)
                assert node.getblockcount() == T - 100 + d - 1
                cs += self.fund(DADDR[ai].spk, ds.count(d))
            self.mine_to(S - 1)
            assert node.getblockcount() == S - 1
            return ai, T // 144, cs

        def build_dated(kind, ai, day, cs):
            a = DADDR[ai]
            if kind == "Dlead":
                tx = new_tx(cs, 40_000); spent = [c[1] for c in cs]
                for k in range(1, len(cs)):
                    tx.wit.vtxinwit[k].scriptWitness.stack = [b"\x04"]
                tx.wit.vtxinwit[0].scriptWitness.stack = a.dated_witness(txwide_msg(tx, spent), 0, day, TXWIDE)
                return tx
            tx = new_tx(cs[:1], 30_000)
            ht = rng.choice([None, None, 0x01, 0x81])
            tx.wit.vtxinwit[0].scriptWitness.stack = a.dated_witness(keypath_msg(tx, [cs[0][1]], 0, ht or 0), 0, day, ht or 0)
            return tx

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
                tx.wit.vtxinwit[0].scriptWitness.stack = a.w_witness(m, ht, j=rng.randrange(2 ** a.tree_h - 1) if kind == "Wslot1" else 0)
            return tx

        def build_script(kind, coin, c):
            s = c["script"]; tx = new_tx([coin], 30_000)
            K1, K2, K3, KT, KS = c["K1"], c["K2"], c["K3"], c["KT"], c["KS"]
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
            tx.wit.vtxinwit[0].scriptWitness.stack = items + [bytes(s), bytes([LEAF_TS | 1]) + c["sib"]]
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

        def rust_valid(tx, spent_ref, hts, bh):
            spent = json.dumps([{"amount": a, "script_pubkey": s.hex(), "height": h} for (a, s), h in zip(spent_ref, hts)])
            out = subprocess.run([rust_bin, "--case", tx.serialize().hex(), spent, str(bh)], capture_output=True, text=True, timeout=60)
            return json.loads(out.stdout.strip().splitlines()[-1])["valid"]

        agree = disagree = valid_n = 0
        by_kind = {}
        dated_tally = {}
        bad = []
        for case in range(n_cases):
            if rng.random() < 0.4:
                kind = rng.choice(script_kinds); ai = None
                c = make_script(kind, case)
                cs = self.fund(c["spk"], 1)
                tx = build_script(kind, cs[0], c)
            elif rng.random() < 0.3:
                kind = rng.choice(["D", "D", "Dlead"]); ai = None
                di, day, cs = plan_dated(3 if kind == "Dlead" else 1)
                tx = build_dated(kind, di, day, cs)
            else:
                ai = rng.randrange(len(addrs)); a = addrs[ai]
                kind = rng.choice([k for k in kinds if not (k == "Wslot1" and a.tree_h < 2)])
                if kind in ("W", "W81", "Wslot1", "txwideW"):   # a W position signs one message once: a fresh address per case
                    a = Address(b"diff w %d" % case, tree_h=a.tree_h); ai = None
                    cs = self.fund(a.spk, 3 if kind == "txwideW" else 1)
                else:
                    cs = [pool[ai].pop() for _ in range(3 if kind.startswith("txwide") else 1)]
                tx = build(kind, a, cs)
            if kind in ("D", "Dlead") and rng.random() < 0.5:
                op = mutate_dated(tx.wit.vtxinwit[0].scriptWitness.stack, rng)
            elif kind in ("D", "Dlead"):
                op = mutate(tx) if rng.random() < 0.4 else "none"
            else:
                op = mutate(tx) if rng.random() < 0.85 else "none"
            hts = [self.hmap[(c[0].hash, c[0].n)] for c in cs[:len(tx.vin)]]
            spent_ref = [(c[1].nValue, bytes(c[1].scriptPubKey)) for c in cs[:len(tx.vin)]]
            bh = node.getblockcount() + 1         # the height the spend would have
            ref_res = qop_ref.validate_tx(qop_ref.parse_tx(tx.serialize()), spent_ref, heights=hts, b0=0, block_height=bh)
            ref_ok = ref_res["valid"]
            if kind in ("D", "Dlead"):
                why = "valid" if ref_ok else "early" if "(early)" in ref_res["tx_rule"] else "maturity" if "maturity" in ref_res["tx_rule"] else "other"
                dated_tally[why] = dated_tally.get(why, 0) + 1
            if rust_bin and rust_valid(tx, spent_ref, hts, bh) != ref_ok:
                ref_ok = None                     # the two independent validators disagree: counted as a disagreement
            try:
                self.generateblock(node, "raw(51)", [tx.serialize().hex()])
                node_ok = True
            except Exception:
                node_ok = False
            if not node_ok and ai is not None:    # coins not spent: return them to the pool (one-time keys are not reused)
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
        self.log.info(f"dated cases by the reference's verdict (valid / early / coin too new / other failure): {dated_tally}")
        self.log.info(f"dated signing: {len(day_used)} day keys used, signer violations {len(qop_sign.VIOLATIONS)}")
        assert_equal(qop_sign.VIOLATIONS, [])
        assert_equal(disagree, 0)


if __name__ == "__main__":
    QOPDiff(__file__).main()
