#!/usr/bin/env python3
"""QOP node: every consensus rule of spec bip/qop.md, sizes, error codes and activation.
Node 0: QOP active from genesis (regtest default). Node 1: -testactivationheight=qop@300, not connected to node 0.
"""
import os

from qop_util import (e_leaf_hash, Address, LEAF_E, LEAF_TS, LEAF_W, ORDER, OUT_SPK, TXWIDE, WKey, branch, e_pub, e_sign, keypath_msg,
                       leaf_hash, new_tx, per_input, program_spk, tagged, th, txwide_msg, NB)
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.crypto.secp256k1 import G, GE
from test_framework.key import sign_schnorr, tweak_add_privkey
from test_framework.messages import COutPoint, CTxOut, tx_from_hex
from test_framework.script import (CScript, OP_2, OP_3, OP_4, OP_CHECKSIG, OP_CHECKSIGADD, OP_NOP, OP_NUMEQUAL, OP_TRUE,
                                   TaprootSignatureHash, taproot_construct)
from test_framework.script_util import script_to_p2sh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

RESULTS = []


class QOPTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-txindex"], ["-txindex", "-testactivationheight=qop@300"]]

    def setup_network(self):
        self.setup_nodes()          # no connections: node 1 runs its own chain

    def check(self, ok, msg):
        RESULTS.append((ok, msg))
        self.log.info(("PASS " if ok else "FAIL ") + msg)

    def fund(self, node, spk):
        h = self.generatetodescriptor(node, 1, f"raw({spk.hex()})", sync_fun=self.no_op)[0]
        cb = node.getblock(h, 2)["tx"][0]
        return (COutPoint(int(cb["txid"], 16), 0), CTxOut(int(cb["vout"][0]["value"] * 100_000_000), spk))

    def mine(self, node, txs):
        try:
            self.generateblock(node, "raw(51)", [t.serialize().hex() for t in txs], sync_fun=self.no_op)
            return True, ""
        except Exception as e:
            return False, str(e)[:160]

    def accept(self, node, tx):
        r = node.testmempoolaccept([tx.serialize().hex()])[0]
        return r["allowed"], r.get("reject-reason", "")

    def run_test(self):
        n0, n1 = self.nodes
        A, B, C, D, Eaddr, Fa = (Address(b"a", tree_h=3), Address(b"b"), Address(b"c", tree_h=2), Address(b"d"), Address(b"e"), Address(b"f"))
        T7, T10 = Address(b"t7", tree_h=7), Address(b"t10", tree_h=10)
        coins = {k: [self.fund(n0, a.spk) for _ in range(4)] for k, a in dict(A=A, B=B, C=C, D=D, E=Eaddr, F=Fa, T7=T7, T10=T10).items()}
        plain = [self.fund(n0, OUT_SPK) for _ in range(2)]
        # tapscript leaf: 2-of-2 BIP 340, sibling is an unrelated hash
        k1, k2 = th(b"ts", b"1"), th(b"ts", b"2")
        X1, X2 = (k1 * G).to_bytes_xonly(), (k2 * G).to_bytes_xonly()
        ts = CScript([X1, OP_CHECKSIG, X2, OP_CHECKSIGADD, 2, OP_NUMEQUAL])
        other = os.urandom(32)
        ts_spk = program_spk(branch(leaf_hash(LEAF_TS, bytes(ts)), other))
        ts_coins = [self.fund(n0, ts_spk) for _ in range(2)]
        # mutation follow-up: E leaves 128 and 129 deep, a W leaf with no siblings, other native
        # witness programs, a long tapscript leaf, and coins for the annex and one-item cases
        xd = th(b"deep", b"x"); kd = b"\x5d" * 16; hEd = e_leaf_hash(e_pub(xd), kd)
        def deep(depth):
            sibs = [tagged(b"QOP test deep sib", bytes([depth]) + i.to_bytes(2, "big")) for i in range(depth)]
            k = hEd
            for sb in sibs:
                k = branch(k, sb)
            return program_spk(k), bytes([LEAF_E | 1]) + kd + b"".join(sibs)       # tree form, 17 + 32 d bytes
        d127, d128, d129 = deep(127), deep(128), deep(129)
        W0 = WKey(b"QOP test depth zero W", b"")
        long_ts = CScript([OP_NOP] * 400 + [OP_TRUE])
        long_spk = program_spk(branch(leaf_hash(LEAF_TS, bytes(long_ts)), other))
        redeem_v3 = bytes(program_spk(os.urandom(32)))      # P2SH-wrapped v3: QOP rules apply to native programs only
        native = {"v2/32": CScript([OP_2, os.urandom(32)]), "v4/32": CScript([OP_4, os.urandom(32)]),
                  "v3/20": CScript([OP_3, os.urandom(20)]), "p2sh(v3/32)": script_to_p2sh_script(redeem_v3)}
        # mutation run 3 follow-up: cache-digest, annex-scan and follower-annex coins
        kp_priv = th(b"kp", b"v1").to_bytes(32, "big")
        tr_kp = taproot_construct((int.from_bytes(kp_priv, "big") * G).to_bytes_xonly(), [])
        v2ann_spk = CScript([OP_2, os.urandom(32)])
        gap = {k: self.fund(n0, v) for k, v in dict(d127=d127[0], d128=d128[0], d129=d129[0], w0=program_spk(leaf_hash(LEAF_W, W0.key)),
                                                   long=long_spk, annex=A.spk, one=A.spk, mE=A.spk, mW=A.spk, mT=T7.spk,
                                                   lead_v2=A.spk, v2ann=v2ann_spk, lead_v1=A.spk, v1kp=tr_kp.scriptPubKey,
                                                   fa_lead=A.spk, fa_fol=A.spk, **native).items()}
        self.generatetodescriptor(n0, COINBASE_MATURITY, "raw(51)", sync_fun=self.no_op)

        next_j = {}
        def one(addr, coin, kind="E", hash_type=None, j=None):
            if kind == "W" and j is None:         # a W position signs one message once: take the next unused position of this address
                j = next_j.get(id(addr), 0); next_j[id(addr)] = j + 1
            tx = new_tx([coin], 30_000)
            m = keypath_msg(tx, [coin[1]], 0, hash_type or 0)
            tx.wit.vtxinwit[0].scriptWitness.stack = addr.e_witness(m, hash_type) if kind == "E" else addr.w_witness(m, hash_type, j)
            return tx

        # (1) default tree
        te, tw = one(A, coins["A"][0], "E"), one(A, coins["A"][1], "W")
        ve, vw = per_input(te.wit.vtxinwit[0].scriptWitness.stack), per_input(tw.wit.vtxinwit[0].scriptWitness.stack)
        ok = self.mine(n0, [te])[0] and self.mine(n0, [tw])[0]
        self.check(ok and ve == 66.0 and vw == 130.25, f"(1) default tree, h = 3: E {ve:.2f} vB (prediction 66.00), W {vw:.2f} vB (prediction 130.25), both mined")

        # (2) tree form: h = 1 (both keys), h = 7 (key 5), h = 10 (key 1000); rejections
        t0, t1 = one(C, coins["C"][0], "W", j=0), one(C, coins["C"][1], "W", j=1)
        v0, v1 = per_input(t0.wit.vtxinwit[0].scriptWitness.stack), per_input(t1.wit.vtxinwit[0].scriptWitness.stack)
        ok = self.mine(n0, [t0])[0] and self.mine(n0, [t1])[0]
        t7, t10 = one(T7, coins["T7"][0], "W", j=5), one(T10, coins["T10"][0], "W", j=1000)
        v7, v10 = per_input(t7.wit.vtxinwit[0].scriptWitness.stack), per_input(t10.wit.vtxinwit[0].scriptWitness.stack)
        ok = ok and self.mine(n0, [t7])[0] and self.mine(n0, [t10])[0]
        self.check(ok and v0 == v1 == 126.25 and v7 == 146.25 and v10 == 158.25,
                   f"(2) tree form: h=2 keys 0 and 1 {v0:.2f}/{v1:.2f} (prediction 126.25), h=7 key 5 {v7:.2f} (146.25), h=10 key 1000 {v10:.2f} (158.25), all mined")
        def tree_bad(mod):
            t = one(T7, coins["T7"][1], "W", j=6); st = t.wit.vtxinwit[0].scriptWitness.stack; st[1] = mod(bytearray(st[1])); return t
        def idx_other(b): b[3] ^= 1; return bytes(b)          # key 6's signature presented as key 7
        def node_flip(b): b[4 + 16 * 3] ^= 1; return bytes(b)
        def short_path(b): return bytes(b[:-1])
        def idx_too_big(b): b[0:4] = (128).to_bytes(4, "big"); return bytes(b)
        tr = [(n, self.accept(n0, tree_bad(f)), w) for n, f, w in [("another position's index", idx_other, "QOP one-time signature invalid"),
              ("flipped path node", node_flip, "Witness program hash mismatch"), ("path one byte short", short_path, "wrong shape"),
              ("index 128 with h = 7", idx_too_big, "wrong shape")]]
        self.check(all((not r[0]) and w in r[1] for _, r, w in tr), "(2b) tree rejections: " + "; ".join(f"{n} ({r[1]})" for n, r, _ in tr))

        # (3) transaction-wide: W lead + 2 followers; E lead + 1 follower
        cs = coins["B"][:3]
        tx = new_tx(cs, 50_000); spent = [c[1] for c in cs]
        tx.wit.vtxinwit[1].scriptWitness.stack = [b"\x04"]; tx.wit.vtxinwit[2].scriptWitness.stack = [b"\x04"]
        tx.wit.vtxinwit[0].scriptWitness.stack = B.w_witness(txwide_msg(tx, spent), TXWIDE)
        sz = [per_input(w.scriptWitness.stack) for w in tx.wit.vtxinwit]
        okw = self.mine(n0, [tx])[0]
        cs = coins["D"][:2]
        tx2 = new_tx(cs, 40_000); spent2 = [c[1] for c in cs]
        tx2.wit.vtxinwit[1].scriptWitness.stack = [b"\x04"]
        tx2.wit.vtxinwit[0].scriptWitness.stack = D.e_witness(txwide_msg(tx2, spent2), TXWIDE)
        sz2 = [per_input(w.scriptWitness.stack) for w in tx2.wit.vtxinwit]
        oke = self.mine(n0, [tx2])[0]
        self.check(okw and oke and sz[0] == 122.5 and sz[1] == 41.75 and sz2[0] == 66.25,
                   f"(3) transaction-wide: W lead {sz[0]:.2f} (122.50) + followers {sz[1]:.2f} (41.75); E lead {sz2[0]:.2f} (66.25) + follower; both mined")

        # (4) tapscript leaf under version 3
        tx = new_tx([ts_coins[0]], 30_000)
        m = TaprootSignatureHash(tx, [ts_coins[0][1]], 0, 0, scriptpath=True, leaf_script=ts, leaf_ver=LEAF_TS, codeseparator_pos=0xffffffff)
        ctrl = bytes([LEAF_TS | 1]) + other
        tx.wit.vtxinwit[0].scriptWitness.stack = [sign_schnorr(k2.to_bytes(32, "big"), m), sign_schnorr(k1.to_bytes(32, "big"), m), bytes(ts), ctrl]
        vts = per_input(tx.wit.vtxinwit[0].scriptWitness.stack)
        okts = self.mine(n0, [tx])[0]
        bad = new_tx([ts_coins[1]], 30_000)
        bad.wit.vtxinwit[0].scriptWitness.stack = [bytes(64), sign_schnorr(k1.to_bytes(32, "big"), m), bytes(ts), ctrl]
        rts = self.accept(n0, bad)
        self.check(okts and vts == 100.0 and not rts[0], f"(4) 2-of-2 tapscript leaf under v3: {vts:.2f} vB (prediction 100.00), mined; bad signature rejected ({rts[1]})")

        # (5) rejections and their error codes
        def w_tampered():
            t = one(A, coins["A"][2], "W"); s = bytearray(t.wit.vtxinwit[0].scriptWitness.stack[0]); s[10 + 2 * NB] ^= 1
            t.wit.vtxinwit[0].scriptWitness.stack[0] = bytes(s); return t
        def wrong_sibling():
            t = one(A, coins["A"][2], "E"); t.wit.vtxinwit[0].scriptWitness.stack[-1] = bytes([0xe3]) + os.urandom(32); return t
        def low_bit_zero():
            t = one(A, coins["A"][2], "E"); c = bytearray(t.wit.vtxinwit[0].scriptWitness.stack[-1]); c[0] &= 0xfe
            t.wit.vtxinwit[0].scriptWitness.stack[-1] = bytes(c); return t
        def e_bad():
            t = one(A, coins["A"][2], "E"); s = bytearray(t.wit.vtxinwit[0].scriptWitness.stack[0]); s[40] ^= 1
            t.wit.vtxinwit[0].scriptWitness.stack[0] = bytes(s); return t
        def extra_item():
            t = one(A, coins["A"][2], "E"); t.wit.vtxinwit[0].scriptWitness.stack.insert(1, b"\x00"); return t
        def follower_alone():
            t = new_tx([coins["A"][2]], 30_000); t.wit.vtxinwit[0].scriptWitness.stack = [b"\x04"]; return t
        def two_facts():
            cs = coins["F"][:2]; t = new_tx(cs, 40_000); sp = [c[1] for c in cs]
            t.wit.vtxinwit[1].scriptWitness.stack = [b"\x04"]
            w = Fa.e_witness(txwide_msg(t, sp), TXWIDE)
            t.wit.vtxinwit[0].scriptWitness.stack = w; t.wit.vtxinwit[1].scriptWitness.stack = list(w); return t
        def follower_first():
            cs = coins["F"][:2]; t = new_tx(cs, 40_000); sp = [c[1] for c in cs]
            t.wit.vtxinwit[0].scriptWitness.stack = [b"\x04"]
            t.wit.vtxinwit[1].scriptWitness.stack = Fa.e_witness(txwide_msg(t, sp), TXWIDE); return t
        cases = [("tampered chain value", w_tampered, "QOP one-time signature invalid"),
                 ("wrong sibling on E", wrong_sibling, "Witness program hash mismatch"),
                 ("control byte low bit 0", low_bit_zero, "QOP control block invalid"),
                 ("E signature bit flipped", e_bad, "Witness program hash mismatch"),
                 ("extra stack item on E", extra_item, "QOP witness stack has the wrong shape"),
                 ("follower without a fact", follower_alone, "qop-follower-rule"),
                 ("two facts for one program", two_facts, "qop-follower-rule"),
                 ("follower before its fact", follower_first, "qop-follower-rule")]
        res = [(name, self.accept(n0, fn()), want) for name, fn, want in cases]
        ok5 = all((not r[0]) and want in r[1] for _, r, want in res)
        self.check(ok5, "(5) rejected with the expected error: " + "; ".join(f"{n} ({r[1]})" for n, r, _ in res))

        # (6) fee bump without re-signing: W signs ALL|ANYONECANPAY, the bump adds a 100,000-sat input
        sp = new_tx([plain[0]], 10_000)
        sp.vout = [CTxOut(100_000, OUT_SPK), CTxOut(plain[0][1].nValue - 110_000, OUT_SPK)]
        sp.wit.vtxinwit[0].scriptWitness.stack = [bytes(CScript([OP_TRUE]))]
        self.mine(n0, [sp])
        small = (COutPoint(int(sp.txid_hex, 16), 0), sp.vout[0])
        coin = coins["E"][0]
        t1 = new_tx([coin], 2_000)
        mw = keypath_msg(t1, [coin[1]], 0, 0x81)
        wit = Eaddr.w_witness(mw, 0x81)
        t1.wit.vtxinwit[0].scriptWitness.stack = wit
        n0.sendrawtransaction(t1.serialize().hex())
        t2 = new_tx([coin, small], 0)
        t2.vout = [t1.vout[0]]                                  # same outputs: ALL still holds, the added coin is all fee
        t2.wit.vtxinwit[0].scriptWitness.stack = list(wit)
        t2.wit.vtxinwit[1].scriptWitness.stack = [bytes(CScript([OP_TRUE]))]
        txid2 = n0.sendrawtransaction(t2.serialize().hex())
        self.generatetodescriptor(n0, 1, "raw(51)", sync_fun=self.no_op)
        mined = n0.getrawtransaction(txid2, True).get("confirmations", 0) >= 1
        self.check(mined and t2.wit.vtxinwit[0].scriptWitness.stack == t1.wit.vtxinwit[0].scriptWitness.stack,
                   f"(6) fee bump: replacement adds an input, W witness byte-identical, mined ({mined})")

        # (8) mutation follow-up: each check pins a rule that a surviving mutant broke
        def e_spend(coin, stack_fn, hash_type=0):
            t = new_tx([coin], 30_000); m = keypath_msg(t, [coin[1]], 0, hash_type)
            t.wit.vtxinwit[0].scriptWitness.stack = stack_fn(m); return t
        cA = coins["A"][2]
        def e_rx(rx):
            def f(m):
                s_ = e_sign(A.x, m, A.e_ctrl); return [rx + s_[32:], A.e_ctrl]
            return f
        off_x = next(x for x in range(2, 100) if GE.lift_x(x) is None).to_bytes(32, "big")
        def e_s_is_n(m):
            s_ = e_sign(A.x, m, A.e_ctrl); return [s_[:32] + ORDER.to_bytes(32, "big"), A.e_ctrl]
        k_inf = 0x1234567 if (0x1234567 * G).y.is_even() else ORDER - 0x1234567
        def e_infinity(m):                          # s = k with R = kG: sG = R, so the recovered key is infinity
            return [(k_inf * G).to_bytes_xonly() + k_inf.to_bytes(32, "big"), A.e_ctrl]
        def w_extra(m):
            w = A.w_witness(m, None, 5); return [w[0], w[1], b"\x01", b"\x01", w[2]]
        annex = b"\x50" + bytes(8)
        ta = new_tx([gap["annex"]], 30_000)
        ma = TaprootSignatureHash(ta, [gap["annex"][1]], 0, 0, scriptpath=False, annex=annex)
        ta.wit.vtxinwit[0].scriptWitness.stack = A.e_witness(ma) + [annex]
        tv2 = new_tx([gap["v2/32"]], 30_000); tv2.wit.vtxinwit[0].scriptWitness.stack = [b"\x01"]
        tfa = new_tx([gap["fa_lead"], gap["fa_fol"]], 40_000); sp_fa = [gap["fa_lead"][1], gap["fa_fol"][1]]
        tfa.wit.vtxinwit[1].scriptWitness.stack = [b"\x04", annex]
        tfa.wit.vtxinwit[0].scriptWitness.stack = A.e_witness(txwide_msg(tfa, sp_fa), TXWIDE)
        pol = [("E signature with its hash type byte doubled", e_spend(cA, lambda m: [e_sign(A.x, m, A.e_ctrl, 1) + b"\x01", A.e_ctrl], 1),
                "QOP Schnorr key recovery failed"),
               ("W signature with its hash type byte doubled", e_spend(cA, lambda m: [A.W.keys[6].sign(m, 1) + b"\x01", A.W.path(6), A.w_ctrl], 1),
                "QOP one-time signature invalid"),
               ("E R_x off the curve", e_spend(cA, e_rx(off_x)), "QOP Schnorr key recovery failed"),
               ("E R_x = 2^256 - 1 (not below p)", e_spend(cA, e_rx(b"\xff" * 32)), "QOP Schnorr key recovery failed"),
               ("E s = n", e_spend(cA, e_s_is_n), "QOP Schnorr key recovery failed"),
               ("E recovered key at infinity (R = kG, s = k)", e_spend(cA, e_infinity), "QOP Schnorr key recovery failed"),
               ("W tree form with two extra items", e_spend(cA, w_extra), "QOP witness stack has the wrong shape"),
               ("E control one byte longer than 1 + 32k", e_spend(cA, lambda m: [e_sign(A.x, m, A.e_ctrl + b"\x00"), A.e_ctrl + b"\x00"]),
                "QOP control block invalid"),
               ("one-item witness [0xc0]", e_spend(gap["one"], lambda m: [b"\xc0"]), "QOP witness stack has the wrong shape"),
               ("E spend with an annex (policy)", ta, "bad-witness-nonstandard"),
               ("native v2/32 input (policy)", tv2, "bad-txns-nonstandard-inputs"),
               ("follower carrying an annex (policy)", tfa, "bad-witness-nonstandard"),
               ("one-item witness [0x50] (not an annex: a stack-shape error)", e_spend(gap["one"], lambda m: [b"\x50"]),
                "QOP witness stack has the wrong shape")]
        rp = [(n, self.accept(n0, t), w) for n, t, w in pol]
        self.check(all((not r[0]) and w in r[1] for _, r, w in rp), "(8a) rejected with the expected error: " + "; ".join(f"{n} ({r[1]})" for n, r, _ in rp))
        tl = new_tx([gap["long"]], 30_000); tl.wit.vtxinwit[0].scriptWitness.stack = [bytes(long_ts), bytes([LEAF_TS | 1]) + other]
        rl = self.accept(n0, tl)
        self.check(rl[0], f"(8b) a 401-byte tapscript leaf under v3 is standard (the stack item limit skips the script and control): {rl}")
        def deep_spend(coin, ctrl):
            t = new_tx([coin], 30_000); m = keypath_msg(t, [coin[1]], 0, 0)
            t.wit.vtxinwit[0].scriptWitness.stack = [e_sign(xd, m, ctrl), ctrl]; return t
        tw0 = new_tx([gap["w0"]], 30_000)
        tw0.wit.vtxinwit[0].scriptWitness.stack = [b"\x00" * 266, bytes(4 + 16), bytes([LEAF_W | 1])]       # tree form with no sibling (m = 0); the single form fails earlier
        r129, r0 = self.mine(n0, [deep_spend(gap["d129"], d129[1])]), self.mine(n0, [tw0])
        r127 = self.mine(n0, [deep_spend(gap["d127"], d127[1])])
        r128 = self.mine(n0, [deep_spend(gap["d128"], d128[1])])
        self.check(r127[0] and (not r128[0]) and "QOP control block invalid" in r128[1] and (not r129[0]) and "QOP control block invalid" in r129[1]
                   and (not r0[0]) and "QOP control block invalid" in r0[1],
                   f"(8c) consensus: E at tree-form depth 127 mined ({r127[0]}); depth 128 rejected ({r128[1][:80]}); depth 129 rejected ({r129[1][:80]}); W leaf with no siblings rejected ({r0[1][:80]})")
        nat = []
        for k in native:
            t = new_tx([gap[k]], 30_000); t.wit.vtxinwit[0].scriptWitness.stack = [b"\x01"]
            if k.startswith("p2sh"):
                t.vin[0].scriptSig = CScript([redeem_v3])
            nat.append((k, t))
        rn = [(k, self.accept(n0, t), self.mine(n0, [t])) for k, t in nat]
        self.check(all((not a[0]) and c[0] for _, a, c in rn),
                   "(8d) other native programs stay anyone-can-spend under QOP and non-standard: " + "; ".join(f"{k} policy ({a[1]}), mined {c[0]}" for k, a, c in rn))
        self.check(self.mine(n0, [ta])[0] and self.mine(n0, [tfa])[0],
                   "(8e) the annexed E spend and the follower with an annex from (8a) are valid by consensus and mined")

        # (8f) the signature cache: a witness checked once (mempool) and then changed must be checked again
        def changed(tx, fn):
            t = tx_from_hex(tx.serialize().hex()); st = t.wit.vtxinwit[0].scriptWitness.stack; fn(st); return t
        def flip_at(i, k):
            def f(st):
                b = bytearray(st[i]); b[k] ^= 1; st[i] = bytes(b)
            return f
        mal = [("E signature byte 40", one(A, gap["mE"], "E"), flip_at(0, 40), "Witness program hash mismatch"),
               ("W chain value", one(A, gap["mW"], "W"), flip_at(0, 10 + 2 * NB), "QOP one-time signature invalid"),
               ("W tree path node", one(T7, gap["mT"], "W", j=3), flip_at(1, 4 + 16 * 3), "Witness program hash mismatch")]
        rm = [(n, self.accept(n0, t), self.mine(n0, [changed(t, fn)]), w) for n, t, fn, w in mal]
        self.check(all(a[0] and (not b[0]) and w in b[1] for _, a, b, w in rm),
                   "(8f) valid spend accepted, then the same transaction with one byte changed is rejected in a block: "
                   + "; ".join(f"{n}: accepted {a[0]}, changed {b[1][:70]}" for n, a, b, _ in rm))

        # (8g) the transaction-wide annex scan reads only v1 and v3 inputs with at least two items
        tg2 = new_tx([gap["lead_v2"], gap["v2ann"]], 40_000); sp2 = [gap["lead_v2"][1], gap["v2ann"][1]]
        tg2.wit.vtxinwit[1].scriptWitness.stack = [b"\x01", b"\x50" + bytes(4)]
        tg2.wit.vtxinwit[0].scriptWitness.stack = A.e_witness(txwide_msg(tg2, sp2), TXWIDE)
        tg1 = new_tx([gap["lead_v1"], gap["v1kp"]], 40_000); sp1 = [gap["lead_v1"][1], gap["v1kp"][1]]
        m1 = TaprootSignatureHash(tg1, sp1, 0, 1, scriptpath=False)
        kp_tw = tweak_add_privkey(kp_priv, tr_kp.tweak)
        sig1 = next(sg for sg in (sign_schnorr(kp_tw, m1, i.to_bytes(32, "big")) for i in range(1, 100_000)) if sg[0] == 0x50)
        tg1.wit.vtxinwit[1].scriptWitness.stack = [sig1]
        tg1.wit.vtxinwit[0].scriptWitness.stack = A.e_witness(txwide_msg(tg1, sp1), TXWIDE)
        r_g1 = self.accept(n0, tg1)
        rg2, rg1 = self.mine(n0, [tg2]), self.mine(n0, [tg1])
        self.check(rg2[0] and r_g1[0] and rg1[0],
                   f"(8g) 0x04 lead beside a native v2/32 input whose last item starts 0x50: mined {rg2}; beside a v1 key-path signature "
                   f"starting 0x50: accepted {r_g1}, mined {rg1[0]}")

        # (7) activation on node 1 (height 300)
        G1 = Address(b"g", tree_h=3)
        c1 = [self.fund(n1, G1.spk) for _ in range(3)]
        tr1 = taproot_construct((th(b"ik", b"1") * G).to_bytes_xonly(), [("t", CScript([OP_TRUE]))])
        pre_v1, pre_wsh = self.fund(n1, tr1.scriptPubKey), self.fund(n1, OUT_SPK)
        self.generatetodescriptor(n1, COINBASE_MATURITY, "raw(51)", sync_fun=self.no_op)
        h_before = n1.getblockcount()
        tv1 = new_tx([pre_v1], 30_000); lf = tr1.leaves["t"]
        tv1.wit.vtxinwit[0].scriptWitness.stack = [bytes(lf.script), bytes([lf.version + tr1.negflag]) + tr1.internal_pubkey + lf.merklebranch]
        twsh = new_tx([pre_wsh], 30_000); twsh.wit.vtxinwit[0].scriptWitness.stack = [bytes(CScript([OP_TRUE]))]
        rv1, rwsh = self.accept(n1, tv1), self.accept(n1, twsh)
        self.check(rv1[0] and rwsh[0], f"(7a) before activation, v1 and P2WSH spends stay standard: v1 {rv1}, P2WSH {rwsh}")
        valid = one(G1, c1[0], "W")
        r_pol = self.accept(n1, valid)
        bad = one(G1, c1[1], "W"); s = bytearray(bad.wit.vtxinwit[0].scriptWitness.stack[0]); s[20] ^= 1
        bad.wit.vtxinwit[0].scriptWitness.stack[0] = bytes(s)
        pre = self.mine(n1, [bad])
        self.generatetodescriptor(n1, 300 - n1.getblockcount(), "raw(51)", sync_fun=self.no_op)
        bad2 = one(G1, c1[2], "W"); s = bytearray(bad2.wit.vtxinwit[0].scriptWitness.stack[0]); s[20] ^= 1
        bad2.wit.vtxinwit[0].scriptWitness.stack[0] = bytes(s)
        post = self.mine(n1, [bad2])
        r_ok = self.accept(n1, valid)
        self.check((not r_pol[0]) and "qop-not-active" in r_pol[1] and pre[0] and (not post[0]) and r_ok[0],
                   f"(7) activation at 300: at height {h_before} a valid W spend is non-standard ({r_pol[1]}) and a tampered one is mined (anyone-can-spend); "
                   f"from 300 the tampered one is rejected ({post[1][:70]}) and the valid one accepted")

        failed = [mm for ok, mm in RESULTS if not ok]
        self.log.info(f"{'ALL CHECKS PASSED' if not failed else 'SOME CHECKS FAILED'} ({len(failed)} failed of {len(RESULTS)})")
        assert_equal(failed, [])


if __name__ == "__main__":
    QOPTest(__file__).main()
