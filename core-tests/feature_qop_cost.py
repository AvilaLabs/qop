#!/usr/bin/env python3
"""H2 cost findings, measured. One block whose single transaction spends N distinct P2QOP outputs through E.
Variant D: hash type default, no annex. Variant T: hash type 0x04 (transaction-wide), no annex.
Variant A: hash type 0x04, each input carries a 1-byte annex. Variant F: one 0x04 lead per program plus followers
on the same program (stresses the facts/followers scan). Prints submitblock wall time per variant.
Honest signers; nothing here deviates."""
import os
import time

from qop_util import OUT_SPK, TXWIDE, Address, keypath_msg, new_tx, per_input, txwide_msg
from test_framework.blocktools import create_block, create_coinbase, add_witness_commitment
from test_framework.messages import COutPoint, CTxOut, CTransaction, CTxIn, CTxInWitness
from test_framework.test_framework import BitcoinTestFramework
from test_framework.script import CScript, OP_TRUE
from test_framework.util import assert_equal

N = int(os.environ.get("QOP_COST_N", "2000"))


class CostTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-par=1"]]

    def fund_many(self, addrs, per):
        """Spend coinbases paid to P2WSH(OP_TRUE) into fan-out transactions, 400 outputs each, mined by generateblock."""
        n = self.nodes[0]
        coins, txs = [], []
        for i in range(0, len(addrs), 400):
            chunk = addrs[i:i + 400]
            cb = self.cbs.pop()
            tx = CTransaction()
            tx.version = 2
            tx.vin = [CTxIn(cb[0])]
            tx.vout = [CTxOut(per, a.spk) for a in chunk]
            tx.wit.vtxinwit = [CTxInWitness()]
            tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(CScript([OP_TRUE]))]
            txs.append(tx)
            for k, a in enumerate(chunk):
                coins.append((a, (COutPoint(tx.txid_int, k), CTxOut(per, a.spk))))
        self.generateblock(n, "raw(51)", [t.serialize().hex() for t in txs])
        return coins

    def submit_timed(self, tx):
        n = self.nodes[0]
        tip = n.getbestblockhash()
        height = n.getblockcount() + 1
        blk = create_block(int(tip, 16), create_coinbase(height), ntime=n.getblock(tip)["time"] + 1, txlist=[tx])
        add_witness_commitment(blk)
        blk.solve()
        t0 = time.perf_counter()
        r = n.submitblock(blk.serialize().hex())
        dt = time.perf_counter() - t0
        return r, dt, len(blk.serialize())

    def build(self, coins, mode):
        per = coins[0][1][1].nValue
        tx = new_tx([c[1] for c in coins], fee=len(coins) * 300)
        spent = [c[1][1] for c in coins]
        if mode == "A":
            for k in range(len(coins)):
                tx.wit.vtxinwit[k].scriptWitness.stack = [b"", b"", b"\x50"]   # annex in place before the message is computed
        if mode == "D":
            for k, (a, c) in enumerate(coins):
                m = keypath_msg(tx, spent, k)
                tx.wit.vtxinwit[k].scriptWitness.stack = a.e_witness(m)
        else:
            m = txwide_msg(tx, spent)
            for k, (a, c) in enumerate(coins):
                w = a.e_witness(m, TXWIDE)
                tx.wit.vtxinwit[k].scriptWitness.stack = w + ([b"\x50"] if mode == "A" else [])
        return tx

    def measure_sizes(self):
        """Single-input W spends from a default address (h = 2 key tree in the W leaf, layout [E, W]) with the output layout
        of feature_qop.py case (1): default hash type at position 0 and a transaction-wide (0x04) lead at position 1, one
        coin each, so every position signs one message. Measured from the weight of the transaction mined into a block."""
        n = self.nodes[0]
        A = Address(b"size h2", tree_h=2)
        assert_equal(A.tree_h, 2)
        hs = self.generatetodescriptor(n, 2, f"raw({A.spk.hex()})")
        coins = []
        for h in hs:
            cb = n.getblock(h, 2)["tx"][0]
            coins.append((COutPoint(int(cb["txid"], 16), 0), CTxOut(int(cb["vout"][0]["value"] * 100_000_000), A.spk)))
        self.generatetodescriptor(n, 100, "raw(51)")
        out = {}
        for kind, coin, j in (("default", coins[0], 0), ("txwide", coins[1], 1)):
            tx = new_tx([coin], 30_000)
            if kind == "default":
                m = keypath_msg(tx, [coin[1]], 0)
                tx.wit.vtxinwit[0].scriptWitness.stack = A.w_witness(m, None, j)
            else:
                m = txwide_msg(tx, [coin[1]])
                tx.wit.vtxinwit[0].scriptWitness.stack = A.w_witness(m, TXWIDE, j)
            r = n.testmempoolaccept([tx.serialize().hex()])[0]
            assert r["allowed"], r
            self.generateblock(n, "raw(51)", [tx.serialize().hex()])
            # 1 input, 1 P2WSH output: 4 * (4 + 1 + 1 + 43 + 4) bytes without witness data, plus 2 for marker and flag
            vb = (tx.get_weight() - 4 * 53 - 2) / 4
            out[kind] = (vb, per_input(tx.wit.vtxinwit[0].scriptWitness.stack), r["vsize"], tx.get_weight())
            self.log.info(f"RESULT size W h=2 {kind}: input {vb:.2f} vB (formula {out[kind][1]:.2f}), tx vsize {r['vsize']} weight {tx.get_weight()}, mined")
        assert out["default"][0] == out["default"][1] and out["txwide"][0] == out["txwide"][1]

    def run_test(self):
        n = self.nodes[0]
        self.measure_sizes()
        hs = self.generatetodescriptor(n, 101 + 3 * N // 400 + 3, f"raw({OUT_SPK.hex()})")
        self.cbs = []
        for h in hs[:3 * N // 400 + 3]:
            cb = n.getblock(h, 2)["tx"][0]
            self.cbs.append((COutPoint(int(cb["txid"], 16), 0), int(cb["vout"][0]["value"] * 100_000_000)))
        res = {}
        for mode in ("D", "T", "A"):
            addrs = [Address(f"cost {mode} {i}".encode()) for i in range(N)]
            coins = self.fund_many(addrs, 20_000)
            tx = self.build(coins, mode)
            r, dt, size = self.submit_timed(tx)
            res[mode] = dt
            self.log.info(f"RESULT mode={mode} N={N} submitblock={r} seconds={dt:.3f} block_bytes={size} weight={tx.get_weight()}")
            assert_equal(r, None)
        self.log.info(f"RESULT ratio T/D={res['T']/res['D']:.2f} A/D={res['A']/res['D']:.2f}")


if __name__ == "__main__":
    CostTest(__file__).main()
