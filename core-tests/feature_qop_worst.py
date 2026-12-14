#!/usr/bin/env python3
"""Worst-case validation cost per QOP path, per weight unit, against BIP 342's own worst case.
Each case is one valid block built by the test and sent with submitblock to a node running one script thread (-par=1)
with a cold signature cache. Honest signers only; every block here is valid."""
import os
import time

from qop_util import (e_leaf_hash, sib as sib_node, LEAF_E, LEAF_TS, LEAF_W, OP_CHECKSIGQOP, OUT_SPK, TXWIDE, Address, ScriptKey, SparseScriptKey, SparseWTree,
                      branch, e_pub, e_sign, keypath_msg, leaf_hash, new_tx, program_spk, tagged, th, txwide_msg)
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.crypto.secp256k1 import G
from test_framework.key import sign_schnorr
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, ser_compact_size, ser_string
from test_framework.script import CScript, CScriptOp, OP_2DUP, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_DUP, OP_NOP, OP_TRUE, OP_VERIFY, \
    TaprootSignatureHash, taproot_construct
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

CHK = CScriptOp(OP_CHECKSIGQOP)
TARGET = int(os.environ.get("QOP_WORST_WU", "1000000"))
CASES = os.environ.get("QOP_WORST_CASES", "taproot,op,optree,w,wtree,e,edeep,txwide").split(",")
PER_TX = 200
RESULTS = []


def wit_size(stack):
    return len(ser_compact_size(len(stack))) + sum(len(ser_string(x)) for x in stack)


class WorstCost(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-par=1", "-maxsigcachesize=32"]]
        self.rpc_timeout = 600

    # ---- funding: coinbases to P2WSH(OP_TRUE), fanned out to many outputs
    def coinbase_pool(self, n_blocks):
        node = self.nodes[0]
        hs = self.generatetodescriptor(node, n_blocks + 101, f"raw({OUT_SPK.hex()})")
        pool = []
        for h in hs[:n_blocks]:
            cb = node.getblock(h, 2)["tx"][0]
            pool.append((COutPoint(int(cb["txid"], 16), 0), int(cb["vout"][0]["value"] * 100_000_000)))
        return pool

    def fund(self, spks, value):
        node = self.nodes[0]
        coins, txs = [], []
        for i in range(0, len(spks), 400):
            chunk = spks[i:i + 400]
            cb = self.pool.pop()
            tx = CTransaction()
            tx.version = 2
            tx.vin = [CTxIn(cb[0])]
            tx.vout = [CTxOut(value, s) for s in chunk]
            tx.wit.vtxinwit = [CTxInWitness()]
            tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(CScript([OP_TRUE]))]
            txs.append(tx)
            coins += [(COutPoint(tx.txid_int, k), CTxOut(value, s)) for k, s in enumerate(chunk)]
        for i in range(0, len(txs), 8):
            self.generateblock(node, "raw(51)", [t.serialize().hex() for t in txs[i:i + 8]])
        return coins

    def submit_timed(self, txs):
        node = self.nodes[0]
        tip = node.getbestblockhash()
        blk = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1), ntime=node.getblock(tip)["time"] + 1, txlist=txs)
        add_witness_commitment(blk)
        blk.solve()
        weight = blk.get_weight()
        t0 = time.perf_counter()
        r = node.submitblock(blk.serialize().hex())
        dt = time.perf_counter() - t0
        return r, dt, weight

    def record(self, name, checks, r, dt, weight):
        us_wu = dt * 1e6 / weight
        RESULTS.append((name, us_wu))
        self.log.info(f"RESULT case={name} accepted={r is None} ({r}) weight={weight} checks={checks} seconds={dt:.3f} "
                      f"us_per_wu={us_wu:.4f} seconds_at_4M={us_wu * 4:.2f}")
        assert_equal(r, None)

    # ---- one-input script cases: repeat a check, pad the script so the budget is used exactly
    def script_case(self, name, unit, last, per_check, stack_items, make_spk, sighash, target):
        n = max(1, (target - 400) // per_check - 1)            # repetitions before the final check
        while True:
            base = CScript([*unit] * n + [*last])
            # budget = witness size + 50 must equal per_check * (n + 1)
            ctrl = make_spk(bytes(base))[1]
            fixed = wit_size(stack_items + [bytes(base), ctrl])
            pad = per_check * (n + 1) - 50 - fixed
            pad -= len(ser_compact_size(len(base) + pad)) - len(ser_compact_size(len(base)))
            script = bytes(base) + bytes([OP_NOP]) * pad
            spk, ctrl = make_spk(script)
            if wit_size(stack_items + [script, ctrl]) + 50 == per_check * (n + 1):
                break
            n -= 1
        coin = self.fund([spk], 100_000)[0]
        tx = new_tx([coin], 10_000)
        items = sighash(tx, coin, script)
        tx.wit.vtxinwit[0].scriptWitness.stack = items + [script, ctrl]
        assert_equal(wit_size(tx.wit.vtxinwit[0].scriptWitness.stack) + 50, per_check * (n + 1))
        r, dt, w = self.submit_timed([tx])
        self.record(name, n + 1, r, dt, w)

    def run_test(self):
        self.pool = self.coinbase_pool(140)
        target = TARGET

        if "taproot" in CASES:                                  # 1. BIP 342: one BIP 340 check per 50 WU
            x = th(b"worst", b"taproot"); X = (x * G).to_bytes_xonly()
            ik = (th(b"worst", b"internal") * G).to_bytes_xonly()
            def mk(script):
                tr = taproot_construct(ik, [("s", CScript(script))]); lf = tr.leaves["s"]
                return tr.scriptPubKey, bytes([lf.version + tr.negflag]) + tr.internal_pubkey + lf.merklebranch
            def sh(tx, coin, script):
                m = TaprootSignatureHash(tx, [coin[1]], 0, 0, scriptpath=True, leaf_script=CScript(script), leaf_ver=LEAF_TS,
                                         codeseparator_pos=0xffffffff)
                return [sign_schnorr(x.to_bytes(32, "big"), m)]
            self.script_case("taproot_checksig_at_budget", [OP_DUP, X, OP_CHECKSIGVERIFY], [X, OP_CHECKSIG], 50, [bytes(64)], mk, sh, target)

        sib = tagged(b"worst", b"sib")
        def mk3(script):
            return program_spk(branch(leaf_hash(LEAF_TS, script), sib)), bytes([LEAF_TS | 1]) + sib
        def op_sh(key):
            def sh(tx, coin, script):
                m = TaprootSignatureHash(tx, [coin[1]], 0, 0, scriptpath=True, leaf_script=CScript(script), leaf_ver=LEAF_TS,
                                         codeseparator_pos=0xffffffff)
                return key.sig_path(m)
            return sh
        if "op" in CASES:                                       # 2. one QOP check per 315 WU, single key
            K = ScriptKey(b"worst op")
            self.script_case("opcode_at_budget", [OP_2DUP, K.pub, CHK, OP_VERIFY], [K.pub, CHK], 315, [bytes(266), b""], mk3, op_sh(K), target)
        if "optree" in CASES:                                   # 3. the same with an h = 24 key and a 388-byte path
            KT = SparseScriptKey(b"worst optree", 24, 0x5a5a5a)
            self.script_case("opcode_tree24_at_budget", [OP_2DUP, KT.pub, CHK, OP_VERIFY], [KT.pub, CHK], int(os.environ.get("QOP_WORST_TREE_CHARGE", 315 + 388 // 4)),
                             [bytes(266), bytes(388)], mk3, op_sh(KT), target)

        def inputs_case(name, spk, per_input_wu, witness_fn, value=20_000, spk_of=None, count=None):
            # spk_of(i) gives input i its own address (a W key signs one message once, so W cases use one key per input)
            n = count() if count else target // per_input_wu
            coins = self.fund([spk_of(i) if spk_of else spk for i in range(n)], value)
            txs = []
            for i in range(0, n, PER_TX):
                cs = coins[i:i + PER_TX]
                tx = new_tx(cs, 300 * len(cs))
                sp = [c[1] for c in cs]
                for k in range(len(cs)):
                    tx.wit.vtxinwit[k].scriptWitness.stack = (witness_fn(keypath_msg(tx, sp, k, 0), i + k) if spk_of
                                                              else witness_fn(keypath_msg(tx, sp, k, 0)))
                txs.append(tx)
            r, dt, w = self.submit_timed(txs)
            self.record(name, n, r, dt, w)

        if "w" in CASES:                                        # 4. W key-path spends
            WA = {}
            def wa(i):
                if i not in WA:
                    WA[i] = Address(b"worst w %d" % i)
                return WA[i]
            inputs_case("w_keypath", None, 470, lambda m, i: wa(i).w_witness(m), spk_of=lambda i: wa(i).spk)
        if "wtree" in CASES:                                    # 5. W tree h = 24 key-path spends
            xw = th(b"worst", b"wtree e"); hE = e_leaf_hash(e_pub(xw), b"\x77" * 16)
            WTS = {}
            def wt(i):
                if i not in WTS:
                    t = SparseWTree(b"worst wtree %d" % i, hE, 24, 0x123456)
                    WTS[i] = (t, program_spk(branch(hE, sib_node(leaf_hash(LEAF_W, t.content)[:16]))))
                return WTS[i]
            wctrl = bytes([LEAF_W | 1]) + hE
            inputs_case("w_tree24_keypath", None, 860, lambda m, i: [wt(i)[0].sign(m), wt(i)[0].path(), wctrl], spk_of=lambda i: wt(i)[1])
        if "e" in CASES:                                        # 6. E key-path spends
            B = Address(b"worst e")
            inputs_case("e_keypath", B.spk, 265, lambda m: B.e_witness(m))
        if "edeep" in CASES:                                    # 7. E at the deepest tree form, 127 nodes
            xd = th(b"worst", b"deep"); kd = b"\x78" * 16; hEd = e_leaf_hash(e_pub(xd), kd)
            sibs = [tagged(b"worst deep sib", i.to_bytes(2, "big")) for i in range(127)]
            k = hEd
            for sb in sibs:
                k = branch(k, sb)
            dctrl = bytes([LEAF_E | 1]) + kd + b"".join(sibs)
            inputs_case("e_depth127", program_spk(k), 4300, lambda m: [e_sign(xd, m, dctrl), dctrl])
        if "txwide" in CASES:                                   # 8. one 0x04 lead per transaction, followers with annexes
            C = Address(b"worst txwide")
            n = target // 175
            coins = self.fund([C.spk] * n, 20_000)
            txs = []
            for i in range(0, n, PER_TX):
                cs = coins[i:i + PER_TX]
                tx = new_tx(cs, 300 * len(cs)); sp = [c[1] for c in cs]
                for kk in range(1, len(cs)):
                    tx.wit.vtxinwit[kk].scriptWitness.stack = [b"\x04", b"\x50"]
                tx.wit.vtxinwit[0].scriptWitness.stack = C.e_witness(txwide_msg(tx, sp), TXWIDE)
                txs.append(tx)
            r, dt, w = self.submit_timed(txs)
            self.record("txwide_followers_annex", n, r, dt, w)

        ref = dict(RESULTS).get("taproot_checksig_at_budget")
        for name, v in RESULTS:
            self.log.info(f"SUMMARY {name}: {v:.4f} us/WU" + (f", {v / ref:.3f} x taproot" if ref else ""))


if __name__ == "__main__":
    WorstCost(__file__).main()
