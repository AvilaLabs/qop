#!/usr/bin/env python3
"""QOP split into two activations: part 1 (QOP, witness v3) and part 2 (QOP scripts, OP_CHECKSIGQOP in v3 tapscript).
QOP is active from genesis here; QOP scripts activates at height H (-testactivationheight=qopscripts@H). Before H, 0xbb in a
v3 0xc0 leaf is OP_SUCCESS187: consensus accepts any stack, policy keeps such spends out of the mempool, and tapscript stack
items keep the 80-byte standard limit. From H, OP_CHECKSIGQOP is enforced and the 388-byte limit applies.
Every key signs once: a fresh key per spend, and the invalid signatures come from another fresh key."""
import os

from qop_util import LEAF_TS, OP_CHECKSIGQOP, ScriptKey, branch, leaf_hash, new_tx, program_spk
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import COutPoint, CTxOut
from test_framework.script import CScript, CScriptOp, OP_DROP, OP_TRUE, TaprootSignatureHash
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

RESULTS = []
CHK = CScriptOp(OP_CHECKSIGQOP)
H = 108   # first block that enforces OP_CHECKSIGQOP


class SplitTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-testactivationheight=qopscripts@{H}"]]

    def check(self, ok, msg):
        RESULTS.append((ok, msg)); self.log.info(("PASS " if ok else "FAIL ") + msg)

    def fund(self, spk):
        n = self.nodes[0]
        h = self.generatetodescriptor(n, 1, f"raw({spk.hex()})")[0]
        cb = n.getblock(h, 2)["tx"][0]
        return (COutPoint(int(cb["txid"], 16), 0), CTxOut(int(cb["vout"][0]["value"] * 100_000_000), spk))

    def mine(self, tx):
        try:
            self.generateblock(self.nodes[0], "raw(51)", [tx.serialize().hex()]); return True, ""
        except Exception as e:
            return False, str(e)[:200]

    def accept(self, tx):
        r = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        return r["allowed"], r.get("reject-reason", "")

    def run_test(self):
        n = self.nodes[0]
        keys = {t: ScriptKey(t) for t in (b"a1", b"a1-bad", b"a2", b"a3", b"a3-bad")}
        scripts = {"a1": CScript([keys[b"a1"].pub, CHK]), "a2": CScript([keys[b"a2"].pub, CHK]),
                   "a3": CScript([keys[b"a3"].pub, CHK]), "drop": CScript([OP_DROP, OP_TRUE])}
        sib = {k: os.urandom(32) for k in scripts}
        spk = {k: program_spk(branch(leaf_hash(LEAF_TS, bytes(s)), sib[k])) for k, s in scripts.items()}
        coin = {k: self.fund(spk[k]) for k in scripts}
        self.generatetodescriptor(n, COINBASE_MATURITY, "raw(51)")
        assert_equal(n.getblockcount(), 4 + COINBASE_MATURITY)

        def spend(name, items_fn):
            s = scripts[name]
            tx = new_tx([coin[name]], 30_000)
            m = TaprootSignatureHash(tx, [coin[name][1]], 0, 0, scriptpath=True, leaf_script=s, leaf_ver=LEAF_TS, codeseparator_pos=0xffffffff)
            tx.wit.vtxinwit[0].scriptWitness.stack = items_fn(m) + [bytes(s), bytes([LEAF_TS | 1]) + sib[name]]
            return tx

        t1 = spend("a1", lambda m: keys[b"a1-bad"].sig_path(m))     # a signature of another key: invalid under OP_CHECKSIGQOP
        t2 = spend("a2", lambda m: keys[b"a2"].sig_path(m))         # valid
        t3 = spend("a3", lambda m: keys[b"a3-bad"].sig_path(m))     # invalid
        e1 = spend("a3", lambda m: [b"", b""])                       # empty signature and path: false under OP_CHECKSIGQOP
        d80 = spend("drop", lambda m: [bytes(80)])
        d81 = spend("drop", lambda m: [bytes(81)])
        d388 = spend("drop", lambda m: [bytes(388)])
        d389 = spend("drop", lambda m: [bytes(389)])

        dep = n.getdeploymentinfo()["deployments"]
        self.check(dep["qop"]["active"] and not dep["qopscripts"]["active"] and dep["qopscripts"]["height"] == H,
                   f"getdeploymentinfo: qop active, qopscripts due at {H} (tip {n.getblockcount()}): {dep['qopscripts']}")

        # before H (the next block is below H): 0xbb is OP_SUCCESS187
        pre = [("invalid signature", self.accept(t1)), ("valid signature", self.accept(t2))]
        self.check(all((not r[0]) and "bad-witness-nonstandard" in r[1] for _, r in pre),
                   "(1) before H the mempool rejects OP_CHECKSIGQOP spends (267-byte signatures exceed the 80-byte item limit): " + "; ".join(f"{k} ({r[1]})" for k, r in pre))
        re1 = self.accept(e1)
        self.check((not re1[0]) and "script-verify-flag-failed" in re1[1] and "OP_SUCCESS" in re1[1],
                   f"(1b) before H a spend with small items is rejected as the non-standard upgradable OP_SUCCESS: {re1[1]}")
        r80, r81 = self.accept(d80), self.accept(d81)
        self.check(r80[0] and (not r81[0]) and "bad-witness-nonstandard" in r81[1],
                   f"(2) before H a v3 tapscript stack item keeps the 80-byte standard limit: 80 bytes {r80}, 81 bytes ({r81[1]})")
        r_t1 = self.mine(t1)
        self.check(r_t1[0] and n.getblockcount() == 5 + COINBASE_MATURITY,
                   f"(3) before H a block with an OP_CHECKSIGQOP spend and an invalid signature is accepted (OP_SUCCESS): {r_t1}")

        # from H on
        self.generatetodescriptor(n, H - 1 - n.getblockcount(), "raw(51)")
        assert_equal(n.getblockcount(), H - 1)
        dep = n.getdeploymentinfo()["deployments"]
        self.check(dep["qopscripts"]["active"], "with the tip at H - 1 getdeploymentinfo reports qopscripts active (it is enforced by the next block)")
        r2, r3 = self.accept(t2), self.accept(t3)
        self.check(r2[0] and (not r3[0]) and "QOP one-time signature invalid" in r3[1],
                   f"(4) with the next block at H the mempool takes the valid spend ({r2}) and rejects the invalid one ({r3[1]})")
        r388, r389 = self.accept(d388), self.accept(d389)
        self.check(r388[0] and (not r389[0]) and "bad-witness-nonstandard" in r389[1],
                   f"(5) with the next block at H the 388-byte item limit applies: 388 bytes {r388}, 389 bytes ({r389[1]})")
        re1 = self.accept(e1)
        self.check((not re1[0]) and "script-verify-flag-failed" in re1[1] and "OP_SUCCESS" not in re1[1],
                   f"(5b) with the next block at H the small-item spend fails as a false OP_CHECKSIGQOP result, not as OP_SUCCESS: {re1[1]}")
        r_t3 = self.mine(t3)
        self.check((not r_t3[0]) and "QOP one-time signature invalid" in r_t3[1] and n.getblockcount() == H - 1,
                   f"(6) at H a block with an OP_CHECKSIGQOP spend and an invalid signature is rejected: {r_t3[1][:110]}")
        r_t2 = self.mine(t2)
        self.check(r_t2[0] and n.getblockcount() == H, f"(7) at H a block with a valid OP_CHECKSIGQOP spend is accepted: {r_t2}")
        dep = n.getdeploymentinfo()["deployments"]
        self.check(dep["qopscripts"]["active"], "getdeploymentinfo: qopscripts active at H")

        failed = [mm for ok, mm in RESULTS if not ok]
        self.log.info(f"{'ALL CHECKS PASSED' if not failed else 'SOME CHECKS FAILED'} ({len(failed)} failed of {len(RESULTS)})")
        assert_equal(failed, [])


if __name__ == "__main__":
    SplitTest(__file__).main()
