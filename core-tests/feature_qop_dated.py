#!/usr/bin/env python3
"""QOP, the dated form of W (spec 3.2.1, section 5): a restored wallet that cannot trust its history spends through the
certificate position. Two rules bound a dated spend with horizon T = B0 + 144 t: the spend is in a block at height T or above
("qop-dated-early" otherwise), and every coin it spends was created at height T - 100 or below ("qop-dated-horizon" otherwise).
It also checks the relay side: a dated sweep over 10,000 vB split into TRUC transactions, and a dated TRUC parent with a P2A
anchor bumped by a child.

Honest signers: every dated signature takes a day key of its own (the DAYS ledger refuses a repeat), every ordinary position signs once.
The dated keys come from the reference signer (QOP_REF_DIR); the first run builds a binder and a calendar (about 134 million chain steps,
a few minutes) and caches them (QOP_DATED_CACHE)."""
import os
import sys

sys.path.insert(0, os.environ.get("QOP_REF_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reference", "python")))
import qop_sign  # noqa: E402

from qop_util import OUT_SPK, keypath_msg, new_tx, per_input, txwide_msg  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402
from test_framework.script import CScript, OP_TRUE  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.util import assert_equal  # noqa: E402

RESULTS = []
B0 = 110                 # QOP's activation height on this regtest chain
DAYS = set()             # (era, day) keys that have signed
M = 100                  # coins of a dated spend are created at T - M or below
P2A = bytes.fromhex("51024e73")      # OP_1 <0x4e73>: pay-to-anchor
TRUE_WSH = CScript([OP_TRUE])


def horizon(day):
    return B0 + 144 * day


class DatedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [[f"-testactivationheight=qop@{B0}", "-txindex"]] * 2

    def setup_network(self):
        self.setup_nodes()          # unconnected: the nodes meet only for the reorg in (5)

    def check(self, ok, msg):
        RESULTS.append((ok, msg)); self.log.info(("PASS " if ok else "FAIL ") + msg)

    # ---- chain helpers
    def mine_to(self, height):
        n = self.nodes[0]
        if height > n.getblockcount():
            self.generatetodescriptor(n, height - n.getblockcount(), "raw(51)", sync_fun=self.no_op)

    def pool_coin(self, k):
        """The coinbase of block k (paid to OP_TRUE), spendable by anyone once mature."""
        n = self.nodes[0]
        cb = n.getblock(n.getblockhash(k), 2)["tx"][0]
        return (COutPoint(int(cb["txid"], 16), 0), CTxOut(int(cb["vout"][0]["value"] * 100_000_000), bytes.fromhex(cb["vout"][0]["scriptPubKey"]["hex"])))

    def pay(self, spk, at_height=None):
        """Create one coin for spk, confirmed at exactly `at_height` (default: the next block). Returns (coin, creation height)."""
        n = self.nodes[0]
        if at_height is not None:
            self.mine_to(at_height - 1)
            assert_equal(n.getblockcount(), at_height - 1)
        h = n.getblockcount() + 1
        pc = self.pool_coin(h - 100)
        tx = new_tx([pc], 10_000, spk)
        self.generateblock(n, "raw(51)", [tx.serialize().hex()], sync_fun=self.no_op)
        return (COutPoint(tx.txid_int, 0), tx.vout[0]), h

    def pay_unconfirmed(self, A):
        """A mempool-only coin for A: an E spend of a confirmed coin of A back to A (the E key signs freely)."""
        n = self.nodes[0]
        coin, _ = self.pay(A.spk)
        tx = new_tx([coin], 30_000, A.spk)
        tx.wit.vtxinwit[0].scriptWitness.stack = A.e_witness(keypath_msg(tx, [coin[1]], 0, 0), 0x00)
        n.sendrawtransaction(tx.serialize().hex())
        return (COutPoint(tx.txid_int, 0), tx.vout[0])

    # ---- spends
    def dated(self, A, coins, day, lead=False, ht=0x00, version=2, outs=None):
        """Dated sweep of `coins` (one input, or a 0x04 lead plus followers) at (era 0, day), a fresh day key. A case meant to
        be refused signs one message too, and only the node sees it; the signer's own coin-height check is used by (7b)."""
        assert (0, day) not in DAYS, "day key reused"
        DAYS.add((0, day))
        tx = new_tx(coins, 30_000)
        tx.version = version
        if outs is not None:
            tx.vout = outs
        spent = [c[1] for c in coins]
        if lead:
            m, ht = txwide_msg(tx, spent), 0x04
        else:
            m = keypath_msg(tx, spent, 0, 0)
        stack = A.dated_witness(m, 0, day, ht)
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        for k in range(1, len(coins)):
            tx.wit.vtxinwit[k].scriptWitness.stack = [b"\x04"]
        return tx, stack

    def ordinary(self, A, coin, j):
        tx = new_tx([coin], 30_000)
        tx.wit.vtxinwit[0].scriptWitness.stack = A.w_witness(keypath_msg(tx, [coin[1]], 0, 0), 0x00, j)
        return tx

    def mined(self, tx):
        try:
            self.generateblock(self.nodes[0], "raw(51)", [tx.serialize().hex()], sync_fun=self.no_op)
            return True
        except Exception:
            return False

    def rejected_both(self, tx):
        """(mempool reason, block reason): both are non-empty when the transaction is refused in both places."""
        n = self.nodes[0]
        r = n.testmempoolaccept([tx.serialize().hex()])[0]
        mem = "" if r["allowed"] else r.get("reject-reason", "?")
        try:
            self.generateblock(n, "raw(51)", [tx.serialize().hex()], sync_fun=self.no_op)
            blk = ""
        except Exception as e:
            blk = str(e)
        return mem, blk

    def run_test(self):
        n = self.nodes[0]
        A = qop_sign.Address(0x7ea1, b"dated functional test", 2)       # default W tree: positions 0..2, certificate at 3
        spk = A.spk

        # ---- coins at chosen heights (before the long mining). Day t has T(t) = 110 + 144 t: T(1) = 254, T(2) = 398, T(3) = 542,
        # T(4) = 686, T(5) = 830, T(6) = 974, T(7) = 1118, T(8) = 1262, T(9) = 1406, T(10) = 1550; a coin at T - 100 is 154, 298, 442, 586, 730, 874 ...
        c_ord0, h0 = self.pay(spk, B0)            # ordinary spend at position 0
        c_sweep, h1 = self.pay(spk)                # (1b) the restore sweep, single input, day 6
        c_lead, h2 = self.pay(spk)                 # (1c) restore sweep, lead and follower, day 5
        c_fol, h3 = self.pay(spk)
        c_ord1, _ = self.pay(spk)                  # ordinary positions 1 and 2
        c_ord2, _ = self.pay(spk)
        c_r1, hr1 = self.pay(spk)                  # (2a) day 0: refused, the coin is newer than T - 100 = 10
        c_l3, hl3 = self.pay(spk)                  # (3a) lead of day 3
        c_l4, hl4 = self.pay(spk)                  # (3b) lead of day 4
        c_e7, he7 = self.pay(spk)                  # (6a) day 7, early tests
        c_e9l, he9l = self.pay(spk)                # (6b) day 9 lead and follower, early tests
        c_e9f, he9f = self.pay(spk)
        c_d1, hd1 = self.pay(spk, horizon(1) - M)      # (2c) created at T - 100 of day 1
        c_d2, hd2 = self.pay(spk, horizon(2) - M + 1)  # (2b) created at T - 99 of day 2
        c_f3, hf3 = self.pay(spk, horizon(3) - M + 1)  # (3a) follower coin created at T - 99 of day 3
        c_f4, hf4 = self.pay(spk, horizon(4) - M)      # (3b) follower coin created at T - 100 of day 4
        self.mine_to(1000)
        t0 = (n.getblockcount() - B0) // 144
        self.log.info(f"tip {n.getblockcount()}, day of the validated tip t0 = {t0}")
        assert_equal(t0, 6)

        # (1) the old device signs ordinary position 0 and it confirms; the restored wallet sees no history (a lying server)
        # and sweeps the rest through the dated form at the day of its tip and the day before
        t = self.ordinary(A, c_ord0, 0)
        self.check(self.mined(t) and n.getrawtransaction(t.txid_hex, True).get("confirmations", 0) >= 1,
                   f"(1a) ordinary W spend at position 0 (coin from height {h0}) mined")
        d1 = t0
        t, st = self.dated(A, [c_sweep], d1)
        v = per_input(st)
        ok = self.mined(t)
        self.check(ok and v == 375.25,
                   f"(1b) restored wallet, dated sweep at day {d1} (horizon {horizon(d1)}, coin from {h1}): {v:.2f} vB (prediction 375.25), mined")
        d2 = t0 - 1
        t, st = self.dated(A, [c_lead, c_fol], d2, lead=True)
        vl, vf = per_input(st), per_input(t.wit.vtxinwit[1].scriptWitness.stack)
        ok = self.mined(t)
        self.check(ok and vl == 375.5 and vf == 41.75,
                   f"(1c) dated 0x04 lead {vl:.2f} vB (prediction 375.50) and follower {vf:.2f} vB, day {d2}, mined")

        # (2) the coin bound: at T - 100 valid, at T - 99 and later refused
        t, _ = self.dated(A, [c_r1], 0)
        mem, blk = self.rejected_both(t)
        self.check("qop-dated-horizon" in mem and "qop-dated-horizon" in blk,
                   f"(2a) coin from height {hr1}, day 0 (horizon {horizon(0)}, newest coin {horizon(0) - M}) refused: mempool '{mem}', block '{blk[:60]}'")
        t, _ = self.dated(A, [c_d2], 2)
        mem, blk = self.rejected_both(t)
        self.check("qop-dated-horizon" in mem and "qop-dated-horizon" in blk,
                   f"(2b) coin from height {hd2} = T - 99 of day 2 (horizon {horizon(2)}) refused: mempool '{mem}', block '{blk[:60]}'")
        t, _ = self.dated(A, [c_d1], 1)
        self.check(self.mined(t), f"(2c) coin from height {hd1} = T - 100 of day 1 (horizon {horizon(1)}) mined")
        parent = self.pay_unconfirmed(A)
        t, _ = self.dated(A, [parent], 11)
        mem, _ = self.rejected_both(t)
        self.check("qop-dated-unconfirmed" in mem,
                   f"(2d) dated spend of an unconfirmed parent, day 11 (horizon {horizon(11)}) refused by policy: '{mem}'")
        t, _ = self.dated(A, [parent], 12)
        r = n.testmempoolaccept([t.serialize().hex()])[0]
        self.check((not r["allowed"]) and "qop-dated-unconfirmed" in r.get("reject-reason", ""),
                   f"(2e) the same unconfirmed parent with day 12 (horizon {horizon(12)}) refused too: '{r.get('reject-reason')}'")

        # (3) a dated lead whose follower's coin is at T - 99 (refused) or T - 100 (mined)
        t, _ = self.dated(A, [c_l3, c_f3], 3, lead=True)
        mem, blk = self.rejected_both(t)
        self.check("qop-dated-horizon" in mem and "qop-dated-horizon" in blk,
                   f"(3a) lead coin from height {hl3}, follower coin from height {hf3} = T - 99 of day 3 (horizon {horizon(3)}) refused: '{mem}'")
        t, _ = self.dated(A, [c_l4, c_f4], 4, lead=True)
        self.check(self.mined(t), f"(3b) lead coin from height {hl4}, follower coin from height {hf4} = T - 100 of day 4 (horizon {horizon(4)}) mined")

        # (4) positions 0, 1, 2 used; a late coin leaves through the dated form once the chain reaches day 8
        for coin, j in ((c_ord1, 1), (c_ord2, 2)):
            self.check(self.mined(self.ordinary(A, coin, j)), f"(4a) ordinary position {j} mined")
        late, hl = self.pay(spk)

        # (6) the spend bound: a dated spend is valid only in a block at height T or above. Mempool and block agree.
        t, _ = self.dated(A, [c_e7], 7)
        mem, blk = self.rejected_both(t)
        self.check("qop-dated-early" in mem and "qop-dated-early" in blk,
                   f"(6a) day 7 (horizon {horizon(7)}), coin from height {he7}, next block {n.getblockcount() + 1}: refused as early: mempool '{mem}', block '{blk[:60]}'")
        self.mine_to(horizon(7) - 2)               # the next block is T - 1
        mem, blk = self.rejected_both(t)
        self.check("qop-dated-early" in mem and "qop-dated-early" in blk,
                   f"(6b) the next block is {n.getblockcount() + 1} = T - 1: still early: mempool '{mem}', block '{blk[:60]}'")
        self.mine_to(horizon(7) - 1)               # the next block is T
        wid = n.sendrawtransaction(t.serialize().hex())
        in_pool = wid in n.getrawmempool()
        self.generatetodescriptor(n, 1, "raw(51)", sync_fun=self.no_op)
        self.check(in_pool and n.getrawtransaction(t.txid_hex, True)["confirmations"] == 1 and n.getblockcount() == horizon(7),
                   f"(6c) tip {horizon(7) - 1}, the next block is T = {horizon(7)}: accepted by the mempool and mined at height {n.getblockcount()}")
        # the same with a lead and a follower, day 9
        t, _ = self.dated(A, [c_e9l, c_e9f], 9, lead=True)
        self.mine_to(horizon(9) - 2)
        mem, blk = self.rejected_both(t)
        self.check("qop-dated-early" in mem and "qop-dated-early" in blk,
                   f"(6d) lead and follower, day 9 (horizon {horizon(9)}), next block T - 1: refused as early: '{mem}'")
        self.mine_to(horizon(9) - 1)
        n.sendrawtransaction(t.serialize().hex())
        self.generatetodescriptor(n, 1, "raw(51)", sync_fun=self.no_op)
        self.check(n.getrawtransaction(t.txid_hex, True).get("confirmations", 0) == 1 and n.getblockcount() == horizon(9), f"(6e) lead and follower accepted with the next block at T = {horizon(9)} and mined")
        # (4b) the late coin, now at least 100 blocks below the horizon of day 8
        self.check(horizon(8) - M >= hl and n.getblockcount() + 1 >= horizon(8), f"(4b) late coin from height {hl}, day 8 horizon {horizon(8)}, next block {n.getblockcount() + 1}")
        t, st = self.dated(A, [late], 8)
        self.check(self.mined(t), f"(4c) late coin from height {hl}, all ordinary positions used, dated sweep at day 8 mined")

        # (5) reorg: a dated child in the mempool leaves it when a reorg moves its parent coin above T - 100. Node 0 holds a short
        # fork where the parent P confirms at 1441 (T - 109); node 1 mines the longer one where P confirms at 1451 (T - 99).
        # On the switch node 0 rechecks its mempool and drops the child; its next template is valid.
        n1 = self.nodes[1]
        d5 = 10
        T5 = horizon(d5)
        self.mine_to(T5 - 110)                      # fork point
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.disconnect_nodes(0, 1)
        parent_tx = new_tx([self.pool_coin(T5 - 109 - 100)], 10_000, spk)
        coin5 = (COutPoint(parent_tx.txid_int, 0), parent_tx.vout[0])
        self.generateblock(n, "raw(51)", [parent_tx.serialize().hex()], sync_fun=self.no_op)        # fork A: P at T - 109
        self.generatetodescriptor(n, 108, "raw(51)", sync_fun=self.no_op)                           # fork A reaches T - 1
        assert_equal(n.getblockcount(), T5 - 1)
        t5, _ = self.dated(A, [coin5], d5)
        wid5 = n.sendrawtransaction(t5.serialize().hex())
        self.check(wid5 in n.getrawmempool(), f"(5a) dated child of a coin from height {T5 - 109} (T - 100 = {T5 - M}) accepted by the mempool with the next block at T = {T5}")
        self.generatetodescriptor(n1, 10, "raw(51)", sync_fun=self.no_op)                           # fork B: empty blocks up to T - 100, then P at T - 99
        self.generateblock(n1, "raw(51)", [parent_tx.serialize().hex()], sync_fun=self.no_op)
        self.generatetodescriptor(n1, 99, "raw(51)", sync_fun=self.no_op)
        assert_equal(n1.getblockcount(), T5)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.check(n.getblockcount() == T5 and parent_tx.txid_hex not in n.getrawmempool()
                   and n.getrawtransaction(parent_tx.txid_hex, True).get("confirmations", 0) == M,
                   f"(5b) node 0 reorganised: the parent is confirmed at height {T5 - M + 1} = T - 99, tip {n.getblockcount()}")
        self.check(wid5 not in n.getrawmempool(), "(5c) the dated child left the mempool in the reorg")
        r = n.testmempoolaccept([t5.serialize().hex()])[0]
        self.check((not r["allowed"]) and "qop-dated-horizon" in r.get("reject-reason", ""),
                   f"(5d) the same child, now spending a coin from height {T5 - M + 1}, refused: '{r.get('reject-reason')}'")
        self.check(len(self.generatetodescriptor(n, 1, "raw(51)", sync_fun=self.no_op)) == 1, "(5e) the next block template is valid and mines")

        # (7) relay: a dated sweep over 10,000 vB split into TRUC (nVersion 3) transactions, each with its own day key
        big_n, big_fee = 250, 30_000
        h_fund = n.getblockcount() + 1
        fund = new_tx([self.pool_coin(h_fund - 100)], 10_000)
        fund.vout = [CTxOut(20_000, spk) for _ in range(big_n)] + [CTxOut(self.pool_coin(h_fund - 100)[1].nValue - 10_000 - big_n * 20_000, OUT_SPK)]
        fund.wit.vtxinwit[0].scriptWitness.stack = []
        self.generateblock(n, "raw(51)", [fund.serialize().hex()], sync_fun=self.no_op)
        big_coins = [(COutPoint(fund.txid_int, i), fund.vout[i]) for i in range(big_n)]
        c_p, hp = self.pay(spk)                      # (7c) parent of the anchor route
        c_fee, _ = self.pay(OUT_SPK)                 # (7c) the child's fee coin, a P2WSH OP_TRUE output
        d13, d14, d15, d16 = 13, 14, 15, 16
        self.mine_to(horizon(d15) - 1)               # the next block is T of day 15
        big, _ = self.dated(A, big_coins, d13, lead=True, version=3)
        rb = n.testmempoolaccept([big.serialize().hex()])[0]
        half = big_n // 2
        t14, _ = self.dated(A, big_coins[:half], d14, lead=True, version=3)
        t15, _ = self.dated(A, big_coins[half:], d15, lead=True, version=3)
        r14, r15 = n.testmempoolaccept([t14.serialize().hex()])[0], n.testmempoolaccept([t15.serialize().hex()])[0]
        for tx_ in (t14, t15):
            n.sendrawtransaction(tx_.serialize().hex())
        pool = set(n.getrawmempool())
        spends_each_other = any(i.prevout.hash in (t14.txid_int, t15.txid_int) for tx_ in (t14, t15) for i in tx_.vin)
        self.generatetodescriptor(n, 1, "raw(51)", sync_fun=self.no_op)
        ok7 = all(n.getrawtransaction(x.txid_hex, True).get("confirmations", 0) == 1 for x in (t14, t15))
        self.check((not rb["allowed"]) and "TRUC-violation" in rb.get("reject-reason", "") and "too big" in rb.get("reject-details", "")
                   and r14["allowed"] and r15["allowed"] and pool >= {t14.txid_hex, t15.txid_hex} and not spends_each_other and ok7
                   and big.get_vsize() > 10_000 and t14.get_vsize() <= 10_000 and t15.get_vsize() <= 10_000,
                   f"(7a) dated sweep of {big_n} coins in one transaction {big.get_vsize()} vB refused: {rb.get('reject-reason')} / {rb.get('reject-details', '')[-40:]}; "
                   f"split in two (days {d14}, {d15}): {t14.get_vsize()} + {t15.get_vsize()} vB, both accepted {r14['allowed']}/{r15['allowed']}, "
                   f"neither spends the other's output {not spends_each_other}, mined {ok7}")

        # (7b) a dated TRUC parent with a P2A anchor, fee-bumped by a child under BIP 431's 1,000 vB child limit
        self.mine_to(horizon(d16) - 1)
        par = CTransaction()
        par.version = 3
        par.vin = [CTxIn(c_p[0], nSequence=0xfffffffd)]
        par.vout = [CTxOut(c_p[1].nValue - 240 - 10, OUT_SPK), CTxOut(240, CScript(P2A))]
        par.wit.vtxinwit = [CTxInWitness()]
        assert (0, d16) not in DAYS
        DAYS.add((0, d16))
        par.wit.vtxinwit[0].scriptWitness.stack = A.dated_witness(keypath_msg(par, [c_p[1]], 0, 0), 0, d16, 0x00, [hp], B0)
        r_alone = n.testmempoolaccept([par.serialize().hex()])[0]
        child = CTransaction()
        child.version = 3
        child.vin = [CTxIn(COutPoint(par.txid_int, 1), nSequence=0xfffffffd), CTxIn(c_fee[0], nSequence=0xfffffffd)]
        child.vout = [CTxOut(240 + c_fee[1].nValue - 20_000, OUT_SPK)]
        child.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        child.wit.vtxinwit[1].scriptWitness.stack = [bytes(TRUE_WSH)]
        res = n.submitpackage([par.serialize().hex(), child.serialize().hex()])
        in_pool = set(n.getrawmempool()) == {par.txid_hex, child.txid_hex}
        self.generatetodescriptor(n, 1, "raw(51)", sync_fun=self.no_op)
        ok7b = all(n.getrawtransaction(x.txid_hex, True).get("confirmations", 0) == 1 for x in (par, child))
        self.check(res["package_msg"] == "success" and in_pool and ok7b and (not r_alone["allowed"]) and "min relay fee not met" in r_alone.get("reject-reason", "")
                   and child.get_vsize() <= 1000,
                   f"(7b) dated TRUC parent with a P2A anchor, day {d16}: parent {par.get_vsize()} vB, alone: {r_alone.get('reject-reason')}; "
                   f"child {child.get_vsize()} vB (limit 1,000); submitpackage {res['package_msg']}; both mined {ok7b}")

        self.check(not qop_sign.VIOLATIONS, f"signer audit: no key signed two different messages or counters {qop_sign.VIOLATIONS}")
        failed = [mm for ok, mm in RESULTS if not ok]
        self.log.info(f"{'ALL CHECKS PASSED' if not failed else 'SOME CHECKS FAILED'} ({len(failed)} failed of {len(RESULTS)})")
        assert_equal(failed, [])


if __name__ == "__main__":
    DatedTest(__file__).main()
