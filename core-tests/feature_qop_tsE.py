#!/usr/bin/env python3
"""QOP with the Schnorr side as an ordinary tapscript leaf <P> OP_CHECKSIG (no key recovery): the compatibility path.
Honest signers; the attacker only uses keys it holds and data it has seen."""
import os

from qop_util import (sib, LEAF_TS, LEAF_W, OUT_SPK, WTree, branch, keypath_msg, leaf_hash, new_tx, per_input, program_spk, tagged, th)
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.crypto.secp256k1 import G
from test_framework.key import sign_schnorr
from test_framework.messages import COutPoint, CTxOut
from test_framework.script import CScript, OP_CHECKSIG, TaprootSignatureHash
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

RESULTS = []
ATTACKER_SPK = program_spk(tagged(b"attacker", b""))


class TsETest(BitcoinTestFramework):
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

    def run_test(self):
        n = self.nodes[0]
        x = th(b"tsE", b"key"); X = (x * G).to_bytes_xonly()
        script = CScript([X, OP_CHECKSIG])
        hE = leaf_hash(LEAF_TS, bytes(script))
        W = WTree(b"tsE W seed", hE, 1, cert=True); hW = leaf_hash(LEAF_W, W.content)      # tree form, h = 1: position 0 and the certificate key
        spk = program_spk(branch(hE, sib(hW[:16])))
        e_ctrl, w_ctrl = bytes([LEAF_TS | 1]) + sib(hW[:16]), bytes([LEAF_W | 1]) + hE
        coins = [self.fund(spk) for _ in range(4)]
        self.generatetodescriptor(n, COINBASE_MATURITY, "raw(51)")

        def e_spend(coin, key, scr, ctrl, out=OUT_SPK, fee=30_000):
            tx = new_tx([coin], fee, out)
            m = TaprootSignatureHash(tx, [coin[1]], 0, 0, scriptpath=True, leaf_script=scr, leaf_ver=LEAF_TS, codeseparator_pos=0xffffffff)
            tx.wit.vtxinwit[0].scriptWitness.stack = [sign_schnorr(key.to_bytes(32, "big"), m), bytes(scr), ctrl]
            return tx

        # (1) E' spend
        t = e_spend(coins[0], x, script, e_ctrl); v = per_input(t.wit.vtxinwit[0].scriptWitness.stack)
        try:
            self.generateblock(n, "raw(51)", [t.serialize().hex()]); ok1 = True
        except Exception:
            ok1 = False
        self.check(ok1 and v == 74.75, f"(1) Schnorr side as plain tapscript: {v:.2f} vB (prediction 74.75), mined")

        # (2) W spend; (3) attacker from the mempool without P
        tw = new_tx([coins[1]], 30_000); m = keypath_msg(tw, [coins[1][1]], 0)
        tw.wit.vtxinwit[0].scriptWitness.stack = [W.keys[0].sign(m), W.path(0), w_ctrl]
        vw = per_input(tw.wit.vtxinwit[0].scriptWitness.stack)
        wid = n.sendrawtransaction(tw.serialize().hex())
        xa = th(b"attacker", b"own"); Xa = (xa * G).to_bytes_xonly(); sa = CScript([Xa, OP_CHECKSIG])
        att = e_spend(coins[1], xa, sa, bytes([LEAF_TS | 1]) + sib(hW[:16]), ATTACKER_SPK, 80_000)   # hW is public once W's key is recovered
        try:
            n.sendrawtransaction(att.serialize().hex(), 0); att_ok, why = True, ""
        except Exception as e:
            att_ok, why = False, str(e)[:110]
        self.generatetodescriptor(n, 1, "raw(51)")
        mined = n.getrawtransaction(wid, True).get("confirmations", 0) >= 1
        self.check(vw == 122.25 and mined and not att_ok,
                   f"(2)+(3) W spend {vw:.2f} vB (prediction 122.25) mined; attacker with hE' and hW but not P rejected ({why})")

        # (4) leaked P and x, sibling guessed
        g = e_spend(coins[2], x, script, bytes([LEAF_TS | 1]) + os.urandom(32), ATTACKER_SPK)
        r = n.testmempoolaccept([g.serialize().hex()])[0]
        self.check(not r["allowed"], f"(4) true P and x with a guessed sibling rejected ({r.get('reject-reason')})")

        failed = [mm for ok, mm in RESULTS if not ok]
        self.log.info(f"{'ALL CHECKS PASSED' if not failed else 'SOME CHECKS FAILED'} ({len(failed)} failed of {len(RESULTS)})")
        assert_equal(failed, [])


if __name__ == "__main__":
    TsETest(__file__).main()
