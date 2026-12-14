#!/usr/bin/env python3
"""QOP fee-bump wallet rules (spec bip/qop.md section 8, "One signature per W key", "Fee bumps", "Positions")
on regtest against Bitcoin Core v32.1 policy: TRUC (nVersion=3), P2A anchors, package submission, sibling eviction, the 10,000 vB cap.
Honest signing only: every W key signs exactly one message (WKey.sign is wrapped below and raises on a second call per key).
Policy used: default -minrelaytxfee (0.1 sat/vB in v32.1); parents are below it and are accepted only with their child (package CPFP)."""
from qop_util import Address, OUT_SPK, TXWIDE, WKey, keypath_msg, txwide_msg
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript, OP_NOP, OP_TRUE
from test_framework.script_util import script_to_p2wsh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

RESULTS = []
P2A = bytes.fromhex("51024e73")                      # OP_1 <0x4e73>: pay-to-anchor
TRUC_MAX = 10_000
LEDGER = {}                                          # id(WKey) -> messages it signed
_orig_sign = WKey.sign


def _guarded_sign(self, m, hash_type=None):
    assert id(self) not in LEDGER, "a W key was asked to sign a second message"
    LEDGER[id(self)] = m
    return _orig_sign(self, m, hash_type)


WKey.sign = _guarded_sign

TRUE_WSH = CScript([OP_TRUE])
PAYEE_SCRIPT = CScript([OP_NOP, OP_TRUE])            # the payee's own script: a different P2WSH than OUT_SPK
PAYEE_SPK = script_to_p2wsh_script(PAYEE_SCRIPT)


def build(coins, outs, version=3):
    tx = CTransaction()
    tx.version = version
    tx.vin = [CTxIn(c[0], nSequence=0xfffffffd) for c in coins]
    tx.vout = list(outs)
    tx.wit.vtxinwit = [CTxInWitness() for _ in coins]
    return tx


class QOPBump(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-txindex", "-acceptnonstdtxn=0"]]

    def check(self, ok, msg):
        RESULTS.append((ok, msg))
        self.log.info(("PASS " if ok else "FAIL ") + msg)

    def fund(self, spk):
        h = self.generatetodescriptor(self.nodes[0], 1, f"raw({spk.hex()})", sync_fun=self.no_op)[0]
        cb = self.nodes[0].getblock(h, 2)["tx"][0]
        return (COutPoint(int(cb["txid"], 16), 0), CTxOut(int(cb["vout"][0]["value"] * 100_000_000), spk))

    def confs(self, coin):
        return self.nodes[0].getrawtransaction(f"{coin[0].hash:064x}", True).get("confirmations", 0)

    def alone(self, tx):
        r = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        return r["allowed"], r.get("reject-reason", ""), r.get("reject-details", "")

    def pkg(self, txs):
        return self.nodes[0].submitpackage([t.serialize().hex() for t in txs])

    def mined(self, txs):
        self.generatetodescriptor(self.nodes[0], 1, "raw(51)", sync_fun=self.no_op)
        return all(self.nodes[0].getrawtransaction(t.txid_hex, True).get("confirmations", 0) >= 1 for t in txs)

    def w_sign(self, tx, i, spent, addr, j=0):
        tx.wit.vtxinwit[i].scriptWitness.stack = addr.w_witness(keypath_msg(tx, spent, i), None, j)

    def run_test(self):
        n0 = self.nodes[0]
        A1, A1b, A2, A3 = (Address(t) for t in (b"bump1", b"bump1b", b"bump2", b"bump3"))
        CH2, CH3 = Address(b"bump2 change", tree_h=2), Address(b"bump3 change", tree_h=2)     # W leaf trees, 4 positions
        TB = Address(b"bump4 big", tree_h=2)
        w_coin = {k: self.fund(a.spk) for k, a in dict(A1=A1, A1b=A1b, A2=A2, A3=A3).items()}
        probe_addr = Address(b"bump1 dust probe")
        probe_coin = self.fund(probe_addr.spk)
        fee_coin = {k: self.fund(OUT_SPK) for k in ("c1", "c1b", "c4")}
        self.generatetodescriptor(n0, COINBASE_MATURITY, "raw(51)", sync_fun=self.no_op)
        # coins for check 4: one funding transaction pays 250 coins of 20,000 sat to the tree-form address TB
        NCOINS = 250
        ft = build([fee_coin["c4"]], [CTxOut(20_000, TB.spk) for _ in range(NCOINS)] + [CTxOut(fee_coin["c4"][1].nValue - NCOINS * 20_000 - 20_000, OUT_SPK)], version=2)
        ft.wit.vtxinwit[0].scriptWitness.stack = [bytes(TRUE_WSH)]
        n0.sendrawtransaction(ft.serialize().hex())
        for k in w_coin:
            assert self.confs(w_coin[k]) >= 6
        self.generatetodescriptor(n0, 6, "raw(51)", sync_fun=self.no_op)
        big_coins = [(COutPoint(int(ft.txid_hex, 16), i), ft.vout[i]) for i in range(NCOINS)]
        assert all(self.confs(c) >= 6 for c in big_coins[:1]) and all(self.confs(c) >= 6 for c in w_coin.values())

        PAY, FEE_P = 100_000, 10          # payment value; parent fee: under 0.06 sat/vB, below the 0.1 sat/vB default -minrelaytxfee
        # ---- (1) anchor route: nVersion=3 W key-path parent with payment + P2A anchor; child spends the anchor + a confirmed fee coin
        # Dust: Core's P2A dust threshold is 240 sat at the 3000 sat/kvB dust relay fee. Probe it: 239 -> "dust", 240 -> only the fee rule is left.
        coin = w_coin["A1"]
        assert self.confs(coin) >= 6
        # the whole coin less the anchor and fee is the payment
        def mk_anchor_parent(coin_, addr, anchor_value, fee):
            p = build([coin_], [CTxOut(coin_[1].nValue - anchor_value - fee, OUT_SPK), CTxOut(anchor_value, CScript(P2A))])
            self.w_sign(p, 0, [coin_[1]], addr)
            return p
        # the dust probe uses a throw-away unsigned-valid-shape parent signed by a separate key so A1 signs only its real message
        assert self.confs(probe_coin) >= 6
        # one message from the probe key: the 240-sat form; the 239-sat form is probed unsigned (policy reads the output before the witness)
        p239 = build([probe_coin], [CTxOut(probe_coin[1].nValue - 239 - FEE_P, OUT_SPK), CTxOut(239, CScript(P2A))])
        p239.wit.vtxinwit[0].scriptWitness.stack = [bytes(100)]
        r239 = self.alone(p239)
        p240 = mk_anchor_parent(probe_coin, probe_addr, 240, FEE_P)
        r240 = self.alone(p240)
        parent = mk_anchor_parent(coin, A1, 240, FEE_P)
        r_alone = self.alone(parent)
        sp = fee_coin["c1"]
        child = build([(COutPoint(int(parent.txid_hex, 16), 1), parent.vout[1]), sp],
                      [CTxOut(240 + sp[1].nValue - 20_000, OUT_SPK)])
        child.wit.vtxinwit[1].scriptWitness.stack = [bytes(TRUE_WSH)]                # anchor input: empty witness
        res = self.pkg([parent, child])
        in_pool = set(n0.getrawmempool()) == {parent.txid_hex, child.txid_hex}
        ok_mined = self.mined([parent, child])
        # prediction: parent 10.5 + W 122.25 (h = 1 tree) + 43 + 13 = 188.75 -> 189 vB; child 10.5 + 41.25 (empty witness) + 41.75 (P2WSH OP_TRUE) + 43 = 136.5 -> 137 vB
        self.check(res["package_msg"] == "success" and in_pool and ok_mined and parent.version == child.version == 3
                   and (not r_alone[0]) and "min relay fee not met" in r_alone[1] and "dust" in r239[1] and "dust" not in r240[1]
                   and parent.get_vsize() == 189 and child.get_vsize() == 137,
                   f"(1) anchor route: parent v3 {parent.get_vsize()} vB (prediction 189), fee {FEE_P} sat = {FEE_P / parent.get_vsize():.3f} sat/vB, alone: {r_alone[1]}; "
                   f"child {child.get_vsize()} vB (137); submitpackage {res['package_msg']}; both mined {ok_mined}; "
                   f"P2A dust: 239 sat -> {r239[1]}, 240 sat -> {r240[1]} (fee rule only); the 240-sat parent signed with a separate probe key and never broadcast")

        # ---- (1b) the same route with a 0-fee parent and a 0-value anchor (ephemeral dust), if v32.1 allows it
        coin_b = w_coin["A1b"]
        pb = build([coin_b], [CTxOut(coin_b[1].nValue, OUT_SPK), CTxOut(0, CScript(P2A))])
        self.w_sign(pb, 0, [coin_b[1]], A1b)
        rb_alone = self.alone(pb)
        spb = fee_coin["c1b"]
        cb = build([(COutPoint(int(pb.txid_hex, 16), 1), pb.vout[1]), spb], [CTxOut(spb[1].nValue - 20_000, OUT_SPK)])
        cb.wit.vtxinwit[1].scriptWitness.stack = [bytes(TRUE_WSH)]
        res_b = self.pkg([pb, cb])
        ok_b = self.mined([pb, cb]) if res_b["package_msg"] == "success" else False
        self.check(res_b["package_msg"] == "success" and ok_b and not rb_alone[0],
                   f"(1b) 0-fee parent + 0-value ephemeral anchor: parent {pb.get_vsize()} vB, alone: {rb_alone[1]}; submitpackage {res_b['package_msg']}; mined {ok_b}")

        # ---- (2) change route: parent pays change to a tree-form [E,W] address, no anchor; child spends the UNCONFIRMED change at position 0
        coin = w_coin["A2"]
        assert self.confs(coin) >= 6
        par = build([coin], [CTxOut(PAY, OUT_SPK), CTxOut(coin[1].nValue - PAY - FEE_P, CH2.spk)])
        self.w_sign(par, 0, [coin[1]], A2)
        r_alone2 = self.alone(par)
        chg = (COutPoint(int(par.txid_hex, 16), 1), par.vout[1])
        ch = build([chg], [CTxOut(chg[1].nValue - 10_000, OUT_SPK)])
        self.w_sign(ch, 0, [chg[1]], CH2, j=0)
        res2 = self.pkg([par, ch])
        ok2 = self.mined([par, ch])
        # prediction: parent 10.5 + 122.25 + 43 + 43 = 218.75 -> 219 vB; child 10.5 + 126.25 (tree h=2: 122.25 + 4) + 43 = 179.75 -> 180 vB
        one_msg = id(A2.W.keys[0]) in LEDGER and id(CH2.W.keys[0]) in LEDGER and all(id(k) not in LEDGER for k in CH2.W.keys[1:])
        self.check(res2["package_msg"] == "success" and ok2 and (not r_alone2[0]) and one_msg and par.get_vsize() == 219 and ch.get_vsize() == 180,
                   f"(2) change route: parent {par.get_vsize()} vB (prediction 219), alone: {r_alone2[1]}; child at position 0 of the change tree {ch.get_vsize()} vB (180); "
                   f"submitpackage {res2['package_msg']}; mined {ok2}; A2's W key signed 1 message (the parent), positions 1..3 of the change tree signed nothing")

        # ---- (3) pinning resistance: the payee spends its output first with a low-fee child; the owner's better child at position 1 evicts it
        coin = w_coin["A3"]
        assert self.confs(coin) >= 6
        par3 = build([coin], [CTxOut(PAY, PAYEE_SPK), CTxOut(coin[1].nValue - PAY - FEE_P, CH3.spk)])
        self.w_sign(par3, 0, [coin[1]], A3)
        pay_out = (COutPoint(int(par3.txid_hex, 16), 0), par3.vout[0])
        chg3 = (COutPoint(int(par3.txid_hex, 16), 1), par3.vout[1])
        # position 0: the owner's first attempt, signed and never broadcast (tree form may do this)
        c_first = build([chg3], [CTxOut(chg3[1].nValue - 2_000, OUT_SPK)])
        self.w_sign(c_first, 0, [chg3[1]], CH3, j=0)
        pc = build([pay_out], [CTxOut(PAY - 400, OUT_SPK)])
        pc.wit.vtxinwit[0].scriptWitness.stack = [bytes(PAYEE_SCRIPT)]
        res3a = self.pkg([par3, pc])
        pool_a = set(n0.getrawmempool())
        c_better = build([chg3], [CTxOut(chg3[1].nValue - 10_000, OUT_SPK)])
        self.w_sign(c_better, 0, [chg3[1]], CH3, j=1)
        err = ""
        try:
            n0.sendrawtransaction(c_better.serialize().hex())
        except Exception as e:
            err = str(e)[:200]
        pool_b = set(n0.getrawmempool())
        ok3 = self.mined([par3, c_better])
        pc_gone = not any(t == pc.txid_hex for t in pool_b)
        pc_mined = False
        try:
            pc_mined = n0.getrawtransaction(pc.txid_hex, True).get("confirmations", 0) >= 1
        except Exception:
            pass
        # prediction: parent 10.5 + 122.25 + 43 + 43 = 218.75 -> 219 vB; payee child 10.5 + 41.75 + 43 = 95.25 -> 96 vB (fee 400 = 4.2 sat/vB); owner child 180 vB (fee 10,000)
        self.check(res3a["package_msg"] == "success" and pool_a == {par3.txid_hex, pc.txid_hex} and not err
                   and pool_b == {par3.txid_hex, c_better.txid_hex} and pc_gone and (not pc_mined) and ok3
                   and par3.get_vsize() == 219 and pc.get_vsize() == 96 and c_better.get_vsize() == 180,
                   f"(3) pinning: parent {par3.get_vsize()} vB (219); payee child {pc.get_vsize()} vB (96, fee 400 sat) accepted in a package; owner child at position 1 {c_better.get_vsize()} vB "
                   f"(180, fee 10,000 sat) {'sent' if not err else 'refused: ' + err}; payee child evicted {pc_gone}; parent + owner child mined {ok3}; "
                   f"position 0 signed a never-broadcast first attempt ({c_first.txid_hex[:12]}...)")

        # ---- (4) size cap: a TRUC transaction over 10,000 vB is refused; the same coins split into two TRUC transactions are accepted
        # A W position can sign only once, so a split needs two messages: the coins sit at a tree-form address and each transaction takes its own position.
        def lead_with_followers(coins, j):
            t = build(coins, [CTxOut(sum(c[1].nValue for c in coins) - 30_000, OUT_SPK)])
            spent = [c[1] for c in coins]
            for k in range(1, len(coins)):
                t.wit.vtxinwit[k].scriptWitness.stack = [b"\x04"]
            t.wit.vtxinwit[0].scriptWitness.stack = TB.w_witness(txwide_msg(t, spent), TXWIDE, j)
            return t
        big = lead_with_followers(big_coins, 0)                                 # position 0: signed, refused, never broadcast
        r_big = self.alone(big)
        half = NCOINS // 2
        t1, t2 = lead_with_followers(big_coins[:half], 1), lead_with_followers(big_coins[half:], 2)
        r1, r2 = self.alone(t1), self.alone(t2)
        n0.sendrawtransaction(t1.serialize().hex())
        n0.sendrawtransaction(t2.serialize().hex())
        ok4 = self.mined([t1, t2])
        # prediction: 10.5 + 126.5 (tree h=2 lead, hash type 0x04: 126.25 + 0.25) + 249 * 41.75 + 43 = 10,575.75 -> 10,576 vB
        self.check((not r_big[0]) and "TRUC-violation" in r_big[1] and "too big" in r_big[2] and big.get_vsize() == 10_576
                   and r1[0] and r2[0] and ok4 and t1.get_vsize() <= TRUC_MAX and t2.get_vsize() <= TRUC_MAX,
                   f"(4) size cap: one transaction of 1 lead + {NCOINS - 1} followers {big.get_vsize()} vB (prediction 10,576) refused: {r_big[1]} / {r_big[2][r_big[2].index("is too big"):]}; "
                   f"split in two (positions 1 and 2): {t1.get_vsize()} + {t2.get_vsize()} vB, neither spends the other, accepted {r1[0]}/{r2[0]}, mined {ok4}")

        # honest-signing ledger: every W key signed at most one message
        n_keys = len(LEDGER)
        self.check(n_keys > 0 and len(set(LEDGER)) == n_keys, f"(5) honest signing: {n_keys} distinct W keys/positions signed, each exactly one message (a second call per key would have raised)")

        failed = [mm for ok, mm in RESULTS if not ok]
        self.log.info(f"{'ALL CHECKS PASSED' if not failed else 'SOME CHECKS FAILED'} ({len(failed)} failed of {len(RESULTS)})")
        assert_equal(failed, [])


if __name__ == "__main__":
    QOPBump(__file__).main()
