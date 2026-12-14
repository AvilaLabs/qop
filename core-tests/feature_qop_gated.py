#!/usr/bin/env python3
"""QOP 2-of-3 with a Schnorr leaf and an OP_CHECKSIGQOP leaf (vectors/wallet_vectors.json, qoptr example c):
qoptr({multi_a(2,A,B,C),qmulti(2,QK_A,QK_B,QK_C)}), spent through the Schnorr leaf ungated, and gated as
and_v(v:sha256(H),multi_a(2,A,B,C)) with the 32-byte preimage gamma = H_QOP/wallet/sgate(s) (bip/qop-wallet.md section 2, "Gated scripts").
Measures both in vB. Honest signers: each Schnorr key signs once per spend; the qmulti leaf keys never sign here; the rejected
spends are the signed ones with witness bytes edited."""
import json
import os
import sys

sys.path.insert(0, os.environ.get("QOP_REF_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reference", "python")))
import wallet_vectors as wv  # noqa: E402

from qop_util import LEAF_TS, OUT_SPK, new_tx, per_input, program_spk  # noqa: E402
from test_framework.blocktools import COINBASE_MATURITY  # noqa: E402
from test_framework.key import sign_schnorr  # noqa: E402
from test_framework.messages import COutPoint, CTxOut  # noqa: E402
from test_framework.script import CScript, TaprootSignatureHash  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.util import assert_equal  # noqa: E402

RESULTS = []
VEC = os.path.join(os.environ.get("QOP_REF_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reference", "python")),
                   "..", "..", "vectors", "wallet_vectors.json")


class GatedTest(BitcoinTestFramework):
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

    def mined(self, tx):
        try:
            self.generateblock(self.nodes[0], "raw(51)", [tx.serialize().hex()])
            return True
        except Exception:
            return False

    def run_test(self):
        n = self.nodes[0]
        V = json.load(open(VEC))["qoptr"]
        c, b = V["c"], V["b"]
        seed1 = bytes.fromhex(b["QK_A"]["seed"])
        privs = [wv.derive(seed1, [wv.QP, 0, 0, 0, 0, 2 + i]) for i in range(3)]         # A, B, C
        gamma = bytes.fromhex(c["gamma"])
        assert len(gamma) == 32
        ctrl = bytes([LEAF_TS | 1]) + bytes.fromhex(c["qmulti_leaf_hash"])             # the qmulti leaf is the sibling
        spk_un, spk_ga = program_spk(bytes.fromhex(c["q_ungated"])), program_spk(bytes.fromhex(c["q_gated"]))
        coins = {"un": self.fund(spk_un), "ga": self.fund(spk_ga), "bad1": self.fund(spk_ga), "bad2": self.fund(spk_ga), "bad3": self.fund(spk_ga)}
        self.generatetodescriptor(n, COINBASE_MATURITY, "raw(51)")

        def spend(name, script_hex, gated):
            """A and B sign, C dissatisfied (an empty signature); gated adds gamma on top of the stack."""
            script = bytes.fromhex(script_hex)
            coin = coins[name]
            tx = new_tx([coin], 30_000, OUT_SPK)
            m = TaprootSignatureHash(tx, [coin[1]], 0, 0, scriptpath=True, leaf_script=CScript(script), leaf_ver=LEAF_TS, codeseparator_pos=0xffffffff)
            items = [b"", sign_schnorr(privs[1].to_bytes(32, "big"), m), sign_schnorr(privs[0].to_bytes(32, "big"), m)]
            if gated:
                items.append(gamma)
            tx.wit.vtxinwit[0].scriptWitness.stack = items + [script, ctrl]
            return tx

        tu = spend("un", c["multi_a_script"], False)
        vu = per_input(tu.wit.vtxinwit[0].scriptWitness.stack)
        self.check(self.mined(tu), f"(1) ungated multi_a(2,A,B,C) Schnorr leaf of the qoptr 2-of-3 mined: {vu:.2f} vB per input")
        tg = spend("ga", c["gated_script"], True)
        vg = per_input(tg.wit.vtxinwit[0].scriptWitness.stack)
        self.check(self.mined(tg), f"(2) gated and_v(v:sha256(H),multi_a(2,A,B,C)) with the 32-byte preimage mined: {vg:.2f} vB per input")
        sdiff = len(bytes.fromhex(c["gated_script"])) - len(bytes.fromhex(c["multi_a_script"]))
        self.check(vg - vu == (sdiff + 33) / 4, f"(3) the gate adds {sdiff} script bytes and a 33-byte witness item: +{vg - vu:.2f} vB")

        # rejections: the signed gated spend with one witness edit each (no second signature)
        def edited(name, fn):
            t = spend(name, c["gated_script"], True)
            fn(t.wit.vtxinwit[0].scriptWitness.stack)
            return t
        def wrong_gamma(st): st[3] = bytes([st[3][0] ^ 1]) + st[3][1:]
        def short_gamma(st): st[3] = st[3][:31]
        def no_gamma(st): del st[3]
        rej = [("wrong preimage", edited("bad1", wrong_gamma)), ("31-byte preimage", edited("bad2", short_gamma)),
               ("no preimage", edited("bad3", no_gamma))]
        res = []
        for nm, t in rej:
            r = n.testmempoolaccept([t.serialize().hex()])[0]
            res.append((nm, r["allowed"], r.get("reject-reason", ""), self.mined(t)))
        self.check(all((not a) and (not mm) for _, a, _, mm in res), "(4) rejected by policy and consensus: " + "; ".join(f"{nm} ({why})" for nm, _, why, _ in res))

        failed = [mm for ok, mm in RESULTS if not ok]
        self.log.info(f"MEASURED ungated {vu:.2f} vB, gated {vg:.2f} vB (+{vg - vu:.2f})")
        self.log.info(f"{'ALL CHECKS PASSED' if not failed else 'SOME CHECKS FAILED'} ({len(failed)} failed of {len(RESULTS)})")
        assert_equal(failed, [])


if __name__ == "__main__":
    GatedTest(__file__).main()
