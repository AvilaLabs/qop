#!/usr/bin/env python3
"""A Lightning-style channel whose every key is a QOP tree key under OP_CHECKSIGQOP.
Honest signers; rejections change inputs only."""
import hashlib

from qop_util import (LEAF_TS, OP_CHECKSIGQOP, Address, ScriptKey, branch, keypath_msg, leaf_hash, per_input, program_spk,
                      tagged, w_recover_key)
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import (CScript, CScriptOp, OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_EQUALVERIFY, OP_SHA256, OP_VERIFY,
                                   TaprootSignatureHash)
from test_framework.script_util import PAY_TO_ANCHOR
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

RESULTS = []
CHK = CScriptOp(OP_CHECKSIGQOP)
DELAY = 10
TRUC_VERSION = 3
ANCHOR_SAT = 240      # the P2A dust threshold: a P2A output of this size is not dust


class PositionCounter:
    """Per-key monotonic counter: advanced BEFORE the signature is produced (spec 8, one position per signature)."""
    def __init__(self):
        self.used = 0

    def next(self):
        j = self.used
        self.used += 1
        return j


class Channel:
    def __init__(self, tag):
        self.A = ScriptKey(tag + b" A fund", tree_h=4)
        self.B = ScriptKey(tag + b" B fund", tree_h=4)
        self.A_delay = ScriptKey(tag + b" A delay", tree_h=3)
        self.B_pen = ScriptKey(tag + b" B pen", tree_h=3)
        self.B_addr = Address(tag + b" B main")
        self.fund_script = CScript([self.A.pub, CHK, OP_VERIFY, self.B.pub, CHK])
        self.fund_sib = tagged(b"ln fund sib", tag)
        self.fund_spk = program_spk(branch(leaf_hash(LEAF_TS, bytes(self.fund_script)), self.fund_sib))
        self.secrets = [tagged(b"ln rev secret", tag + bytes([n])) for n in range(8)]

    def to_local(self, n):
        rev = CScript([OP_SHA256, hashlib.sha256(self.secrets[n]).digest(), OP_EQUALVERIFY, self.B_pen.pub, CHK])
        dly = CScript([DELAY, OP_CHECKSEQUENCEVERIFY, OP_DROP, self.A_delay.pub, CHK])
        hr, hd = leaf_hash(LEAF_TS, bytes(rev)), leaf_hash(LEAF_TS, bytes(dly))
        return {"spk": program_spk(branch(hr, hd)), "rev": (rev, hd), "dly": (dly, hr)}


class LnTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-txindex"]]

    def check(self, ok, msg):
        RESULTS.append((ok, msg)); self.log.info(("PASS " if ok else "FAIL ") + msg)

    def fund(self, spk):
        n = self.nodes[0]
        h = self.generatetodescriptor(n, 1, f"raw({spk.hex()})")[0]
        cb = n.getblock(h, 2)["tx"][0]
        return (COutPoint(int(cb["txid"], 16), 0), CTxOut(int(cb["vout"][0]["value"] * 100_000_000), spk))

    def accept(self, tx):
        r = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        return r["allowed"], r.get("reject-reason", "")

    def mine(self, tx):
        try:
            self.generateblock(self.nodes[0], "raw(51)", [tx.serialize().hex()]); return True, ""
        except Exception as e:
            return False, str(e)[:150]

    def script_msg(self, tx, spent, script):
        return TaprootSignatureHash(tx, [spent], 0, 0, scriptpath=True, leaf_script=script, leaf_ver=LEAF_TS, codeseparator_pos=0xffffffff)

    def commitment(self, ch, coin, n, to_local_sat, fee=50_000):
        """Version 3 (TRUC) commitment: to_local, B's main output and a 240-sat P2A anchor that anyone can spend."""
        tl = ch.to_local(n)
        tx = CTransaction(); tx.version = TRUC_VERSION
        tx.vin = [CTxIn(coin[0], nSequence=0xfffffffd)]
        total = coin[1].nValue - fee
        tx.vout = [CTxOut(to_local_sat, tl["spk"]), CTxOut(total - to_local_sat - ANCHOR_SAT, ch.B_addr.spk),
                   CTxOut(ANCHOR_SAT, PAY_TO_ANCHOR)]
        tx.wit.vtxinwit = [CTxInWitness()]
        m = self.script_msg(tx, coin[1], ch.fund_script)
        tx.wit.vtxinwit[0].scriptWitness.stack = (ch.B.sig_path(m, j=2 * n) + ch.A.sig_path(m, j=2 * n)
                                                  + [bytes(ch.fund_script), bytes([LEAF_TS | 1]) + ch.fund_sib])
        return tx, tl

    def sweep(self, com, tl, leaf, key, j, extra, seq):
        script, sib = tl[leaf]
        coin = (COutPoint(com.txid_int, 0), com.vout[0])
        tx = CTransaction(); tx.version = 2
        tx.vin = [CTxIn(coin[0], nSequence=seq)]
        tx.vout = [CTxOut(coin[1].nValue - 30_000, CScript([1, bytes(32)]))]
        tx.wit.vtxinwit = [CTxInWitness()]
        m = self.script_msg(tx, coin[1], script)
        tx.wit.vtxinwit[0].scriptWitness.stack = key.sig_path(m, j=j) + extra + [bytes(script), bytes([LEAF_TS | 1]) + sib]
        return tx

    def run_test(self):
        c1, c2 = Channel(b"ch1"), Channel(b"ch2")
        c3, c4 = Channel(b"ch3"), Channel(b"ch4")
        fee_keys = Address(b"ln anchor fee wallet", tree_h=3)       # off-chain tree key; the child signs at a fresh position
        f1, f2, f3 = self.fund(c1.fund_spk), self.fund(c2.fund_spk), self.fund(c3.fund_spk)
        f4, ffee = self.fund(c4.fund_spk), self.fund(fee_keys.spk)
        self.generatetodescriptor(self.nodes[0], COINBASE_MATURITY, "raw(51)")

        # scenario 1: states 0 and 1 signed, state 0 revoked, A broadcasts state 0
        com0, tl0 = self.commitment(c1, f1, 0, 3_000_000_000)
        com1, _ = self.commitment(c1, f1, 1, 2_000_000_000)
        s0 = c1.secrets[0]                                        # A -> B on moving to state 1
        sz = per_input(com0.wit.vtxinwit[0].scriptWitness.stack)
        r = self.mine(com0)
        self.check(r[0] and sz == 244.25, f"(1) revoked commitment 0 (2-of-2 tree keys) mined: {sz:.2f} vB (prediction 244.25) {r}")
        early = self.accept(self.sweep(com0, tl0, "dly", c1.A_delay, 0, [], DELAY))
        pen = self.sweep(com0, tl0, "rev", c1.B_pen, 0, [s0], 0xfffffffd)
        szp = per_input(pen.wit.vtxinwit[0].scriptWitness.stack)
        rp = self.mine(pen)
        self.check((not early[0]) and "non-BIP68-final" in early[1] and rp[0] and szp == 160.0,
                   f"(2) A's delayed spend before {DELAY} blocks rejected ({early[1]}); B's revocation sweep mined: {szp:.2f} vB (prediction 160.00) {rp}")
        self.check(com1.vin[0].prevout == com0.vin[0].prevout, "(3) commitment 1 spends the same funding output (now unspendable: channel closed by the penalty)")

        # scenario 2: honest close of a second channel at state 1
        c2com1, tl1 = self.commitment(c2, f2, 1, 2_000_000_000)
        r = self.mine(c2com1)
        wrong = self.accept(self.sweep(c2com1, tl1, "rev", c2.B_pen, 1, [c2.secrets[0]], 0xfffffffd))
        early = self.accept(self.sweep(c2com1, tl1, "dly", c2.A_delay, 1, [], DELAY))
        self.check(r[0] and (not wrong[0]) and (not early[0]) and "non-BIP68-final" in early[1],
                   f"(4) honest commitment 1 mined; B with a wrong secret rejected ({wrong[1]}); A early rejected ({early[1]})")
        self.generatetodescriptor(self.nodes[0], DELAY, "raw(51)")
        late = self.sweep(c2com1, tl1, "dly", c2.A_delay, 1, [], DELAY)
        szd = per_input(late.wit.vtxinwit[0].scriptWitness.stack)
        rl = self.mine(late)
        self.check(rl[0] and szd == 143.75, f"(5) A's delayed spend after {DELAY} blocks mined: {szd:.2f} vB (prediction 143.75) {rl}")

        # scenario 3: revoked commitment with to_local and three HTLC-style outputs (same revocation script shape),
        # one justice transaction sweeps all four; B signs each input at its own position from a counter
        amounts = [1_000_000_000, 300_000_000, 200_000_000, 100_000_000]
        tl3 = c3.to_local(0)
        com3 = CTransaction(); com3.version = TRUC_VERSION
        com3.vin = [CTxIn(f3[0], nSequence=0xfffffffd)]
        com3.vout = ([CTxOut(a, tl3["spk"]) for a in amounts] + [CTxOut(f3[1].nValue - 50_000 - sum(amounts) - ANCHOR_SAT, c3.B_addr.spk),
                                                                 CTxOut(ANCHOR_SAT, PAY_TO_ANCHOR)])
        com3.wit.vtxinwit = [CTxInWitness()]
        m = self.script_msg(com3, f3[1], c3.fund_script)
        com3.wit.vtxinwit[0].scriptWitness.stack = (c3.B.sig_path(m, j=0) + c3.A.sig_path(m, j=0)
                                                    + [bytes(c3.fund_script), bytes([LEAF_TS | 1]) + c3.fund_sib])
        rc = self.mine(com3)
        script, sib = tl3["rev"]
        spent = [com3.vout[i] for i in range(4)]
        jt = CTransaction(); jt.version = 2
        jt.vin = [CTxIn(COutPoint(com3.txid_int, i), nSequence=0xfffffffd) for i in range(4)]
        jt.vout = [CTxOut(sum(amounts) - 100_000, CScript([1, bytes(32)]))]
        jt.wit.vtxinwit = [CTxInWitness() for _ in range(4)]
        counter, used, msgs, sigs = PositionCounter(), [], [], []
        for i in range(4):
            j = counter.next()                                    # advanced before the signature exists
            mi = TaprootSignatureHash(jt, spent, 0, i, scriptpath=True, leaf_script=script, leaf_ver=LEAF_TS, codeseparator_pos=0xffffffff)
            sp = c3.B_pen.sig_path(mi, j=j)
            jt.wit.vtxinwit[i].scriptWitness.stack = sp + [c3.secrets[0], bytes(script), bytes([LEAF_TS | 1]) + sib]
            used.append(int.from_bytes(sp[1][:4], "big")); msgs.append(mi); sigs.append(sp[0])
        verified = all(w_recover_key(sigs[i], msgs[i], c3.B_pen.W.keys[used[i]].ps) == c3.B_pen.W.keys[used[i]].key for i in range(4))
        va = self.accept(jt)
        vsize = jt.get_vsize()
        rj = self.mine(jt)
        self.check(rc[0] and va[0] and rj[0] and len(set(used)) == 4 and used == [0, 1, 2, 3] and verified,
                   f"(6) justice tx sweeping to_local + 3 HTLC outputs: 4 inputs at distinct positions {used}, each signature verifies at its own position, "
                   f"accepted and mined: {vsize} vB {va} {rj}")

        # scenario 4: the commitment pays no fee; a CPFP child spends the P2A anchor and brings a fee
        # input from an off-chain tree key (position 5, signed once); both go in as a package and are mined
        com4, _ = self.commitment(c4, f4, 0, 3_000_000_000, fee=0)
        alone = self.accept(com4)
        child = CTransaction(); child.version = TRUC_VERSION
        anchor = CTxOut(ANCHOR_SAT, PAY_TO_ANCHOR)
        child.vin = [CTxIn(COutPoint(com4.txid_int, 2), nSequence=0xfffffffd), CTxIn(ffee[0], nSequence=0xfffffffd)]
        child.vout = [CTxOut(ANCHOR_SAT + ffee[1].nValue - 30_000, CScript([1, bytes(32)]))]
        child.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]        # the anchor input carries no witness
        mc = keypath_msg(child, [anchor, ffee[1]], 1)
        child.wit.vtxinwit[1].scriptWitness.stack = fee_keys.w_witness(mc, None, 5)
        res = self.nodes[0].submitpackage([com4.serialize().hex(), child.serialize().hex()])
        in_pool = set(self.nodes[0].getrawmempool())
        self.generatetodescriptor(self.nodes[0], 1, "raw(51)")
        mined = [self.nodes[0].getrawtransaction(t.txid_hex, True).get("confirmations", 0) for t in (com4, child)]
        self.check((not alone[0]) and res["package_msg"] == "success" and in_pool == {com4.txid_hex, child.txid_hex} and mined == [1, 1]
                   and child.get_vsize() <= 1000,
                   f"(7) v3 commitment with no fee alone rejected ({alone[1]}); CPFP child spending the P2A anchor, fee input signed at tree position 5, "
                   f"submitted as a package ({res['package_msg']}) and mined: child {child.get_vsize()} vB")

        failed = [mm for ok, mm in RESULTS if not ok]
        self.log.info(f"{'ALL CHECKS PASSED' if not failed else 'SOME CHECKS FAILED'} ({len(failed)} failed of {len(RESULTS)})")
        assert_equal(failed, [])


if __name__ == "__main__":
    LnTest(__file__).main()
