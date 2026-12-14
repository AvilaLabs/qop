#!/usr/bin/env python3
"""Minimal QOP node next to stock Bitcoin Core v32.1.0, and the instant-break model.
Node 1 needs PREVIOUS_RELEASES_DIR with v32.1/bin."""
import os

from qop_util import (Address, sib, LEAF_E, LEAF_TS, LEAF_W, NB, OUT_SPK, TXWIDE, ScriptKey, OP_CHECKSIGQOP, branch, e_sign, keypath_msg,
                       leaf_hash, new_tx, program_spk, tagged, th, txwide_msg, w_recover_key)
from test_framework.blocktools import COINBASE_MATURITY, add_witness_commitment, create_block, create_coinbase
from test_framework.crypto.secp256k1 import G
from test_framework.key import sign_schnorr
from test_framework.messages import COutPoint, CTxOut
from test_framework.script import (CScript, CScriptOp, OP_2, OP_ADD, OP_CHECKSIG, OP_FROMALTSTACK, OP_NUMEQUAL, OP_TOALTSTACK,
                                   TaprootSignatureHash)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

RESULTS = []
ATTACKER_SPK = program_spk(tagged(b"attacker", b"net"))
CHK = CScriptOp(OP_CHECKSIGQOP)


class NetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-txindex"], ["-txindex"]]

    def setup_nodes(self):
        self.add_nodes(2, self.extra_args, versions=[None, 320100])
        self.start_nodes()

    def check(self, ok, msg):
        RESULTS.append((ok, msg)); self.log.info(("PASS " if ok else "FAIL ") + msg)

    def fund(self, spk):
        n = self.nodes[0]
        h = self.generatetodescriptor(n, 1, f"raw({spk.hex()})")[0]
        cb = n.getblock(h, 2)["tx"][0]
        return (COutPoint(int(cb["txid"], 16), 0), CTxOut(int(cb["vout"][0]["value"] * 100_000_000), spk))

    def run_test(self):
        n0, n1 = self.nodes
        self.log.info(f"node0 binary {n0.args[0]}; node1 binary {n1.args[0]}")
        A, B, T, D = Address(b"n a"), Address(b"n b"), Address(b"n t", tree_h=3), Address(b"n d")
        K1, K2, K3 = ScriptKey(b"n k1"), ScriptKey(b"n k2"), ScriptKey(b"n k3")
        ms = CScript([K1.pub, CHK, OP_TOALTSTACK, K2.pub, CHK, OP_FROMALTSTACK, OP_ADD, OP_TOALTSTACK,
                      K3.pub, CHK, OP_FROMALTSTACK, OP_ADD, OP_2, OP_NUMEQUAL])
        ms_sib = tagged(b"ms sib", b""); ms_spk = program_spk(branch(leaf_hash(LEAF_TS, bytes(ms)), ms_sib))
        xe = th(b"n tsE", b"x"); Xe = (xe * G).to_bytes_xonly(); es = CScript([Xe, OP_CHECKSIG])
        Wts = Address(b"n tsE W")                       # reuse its W key object below with E' as the sibling
        from qop_util import WKey
        hEs = leaf_hash(LEAF_TS, bytes(es)); Wk = WKey(b"n tsE W seed", hEs); hWk = leaf_hash(LEAF_W, Wk.key)
        tse_spk = program_spk(branch(hEs, sib(hWk[:16])))
        coins = {"A": [self.fund(A.spk) for _ in range(3)], "B": [self.fund(B.spk) for _ in range(3)], "T": [self.fund(T.spk)],
                 "D": [self.fund(D.spk) for _ in range(2)], "MS": [self.fund(ms_spk)], "TSE": [self.fund(tse_spk)]}
        Leak, Hid, Gate = Address(b"n leak"), Address(b"n hidden"), Address(b"n gate")
        coins["LEAK"] = [self.fund(Leak.spk)]; coins["HID"] = [self.fund(Hid.spk)]; coins["GATE"] = [self.fund(Gate.spk)]
        self.generatetodescriptor(n0, COINBASE_MATURITY, "raw(51)")

        used = {}
        def one(addr, coin, kind, j=None):
            if kind == "W" and j is None:         # each W position signs one message once
                j = used.get(id(addr), 0); used[id(addr)] = j + 1
            tx = new_tx([coin], 30_000); m = keypath_msg(tx, [coin[1]], 0)
            tx.wit.vtxinwit[0].scriptWitness.stack = addr.e_witness(m) if kind == "E" else addr.w_witness(m, None, j)
            return tx

        def lead(addr, cs):
            tx = new_tx(cs, 40_000); sp = [c[1] for c in cs]
            for k in range(1, len(cs)):
                tx.wit.vtxinwit[k].scriptWitness.stack = [b"\x04"]
            tx.wit.vtxinwit[0].scriptWitness.stack = addr.w_witness(txwide_msg(tx, sp), TXWIDE)
            return tx

        def ms_spend(coin):
            tx = new_tx([coin], 30_000)
            m = TaprootSignatureHash(tx, [coin[1]], 0, 0, scriptpath=True, leaf_script=ms, leaf_ver=LEAF_TS, codeseparator_pos=0xffffffff)
            tx.wit.vtxinwit[0].scriptWitness.stack = [b"", b""] + K2.sig_path(m) + K1.sig_path(m) + [bytes(ms), bytes([LEAF_TS | 1]) + ms_sib]
            return tx

        def tse_spend(coin):
            tx = new_tx([coin], 30_000)
            m = TaprootSignatureHash(tx, [coin[1]], 0, 0, scriptpath=True, leaf_script=es, leaf_ver=LEAF_TS, codeseparator_pos=0xffffffff)
            tx.wit.vtxinwit[0].scriptWitness.stack = [sign_schnorr(xe.to_bytes(32, "big"), m), bytes(es), bytes([LEAF_TS | 1]) + sib(hWk[:16])]
            return tx

        # (1)
        txs = [one(A, coins["A"][0], "E"), one(B, coins["B"][0], "W"), one(T, coins["T"][0], "W", j=2), lead(D, coins["D"]),
               ms_spend(coins["MS"][0]), tse_spend(coins["TSE"][0])]
        blk = self.generateblock(n0, "raw(51)", [t.serialize().hex() for t in txs])["hash"]
        self.sync_blocks()
        self.check(n1.getbestblockhash() == blk and n1.getblock(blk)["nTx"] == 7,
                   "(1) block with E, W, tree W, tx-wide lead + follower, 2-of-3 OP_CHECKSIGQOP, plain-tapscript E: stock v32.1 synced to it")
        # (2)
        self.generatetodescriptor(n1, 3, "raw(51)")
        self.check(n0.getbestblockhash() == n1.getbestblockhash(), "(2) 3 stock-mined blocks; minimal node synced")
        # (3)
        self.disconnect_nodes(0, 1)
        bad = one(B, coins["B"][1], "W"); s = bytearray(bad.wit.vtxinwit[0].scriptWitness.stack[0]); s[10 + 3 * NB] ^= 1
        bad.wit.vtxinwit[0].scriptWitness.stack[0] = bytes(s)
        tip = n0.getbestblockhash(); h = n0.getblockcount()
        b = create_block(int(tip, 16), create_coinbase(h + 1), ntime=n0.getblock(tip)["time"] + 1, txlist=[bad])
        add_witness_commitment(b); b.solve()
        r0, r1 = n0.submitblock(b.serialize().hex()), n1.submitblock(b.serialize().hex())
        self.check(r0 is not None and r1 is None and n1.getbestblockhash() == b.hash_hex, f"(3) tampered-W block: minimal node rejected ({r0}); stock took it as tip")
        # (4)
        new = self.generatetodescriptor(n0, 2, "raw(51)", sync_fun=self.no_op)
        for hh in new:
            n1.submitblock(n0.getblock(hh, 0))
        conf = n1.getblock(b.hash_hex)["confirmations"]
        self.check(n1.getbestblockhash() == new[-1] and conf == -1, f"(4) stock reorged onto the QOP node's chain (bad block confirmations {conf})")
        self.connect_nodes(0, 1)

        # (5) instant break: the attacker turns any public key it learns into its private key
        def attack(addr, coin, P_known, kappa):
            ow = one(addr, coin, "W")
            wid = n0.sendrawtransaction(ow.serialize().hex())
            sig, path, ctrl = ow.wit.vtxinwit[0].scriptWitness.stack
            m = keypath_msg(ow, [coin[1]], 0)
            pt = tagged(b"QOP/seed", ctrl[1:])[:16]
            K = w_recover_key(sig[:266], m, tagged(b"QOP/seed", ctrl[1:] + path[:4])[:16])
            j, h = int.from_bytes(path[:4], "big"), (len(path) - 4) // 16
            r = tagged(b"QOP/leaf", pt + path[:4] + K)[:16]
            for l in range(1, h + 1):                                          # the tree content, from the key and the path
                nd = path[4 + 16 * (l - 1):4 + 16 * l]
                lr = (r, nd) if (j >> (l - 1)) & 1 == 0 else (nd, r)
                r = tagged(b"QOP/node", pt + bytes([l]) + (j >> l).to_bytes(4, "big") + lr[0] + lr[1])[:16]
            hW = leaf_hash(LEAF_W, tagged(b"QOP/tree", pt + bytes([h]) + r))   # learned from the mempool
            at = new_tx([coin], 80_000, ATTACKER_SPK); ma = keypath_msg(at, [coin[1]], 0)
            e_ctrl = bytes([LEAF_E | 1]) + kappa + hW[:16]
            x = addr.x if P_known else th(b"attacker", b"own key")            # the break only works on a key it has seen
            at.wit.vtxinwit[0].scriptWitness.stack = [e_sign(x, ma, e_ctrl), e_ctrl]
            try:
                aid = n0.sendrawtransaction(at.serialize().hex(), 0); ok = True
            except Exception as e:
                aid, ok = str(e)[:100], False
            self.generatetodescriptor(n0, 1, "raw(51)", sync_fun=self.no_op)
            stolen = ok and n0.getrawtransaction(aid, True).get("confirmations", 0) >= 1
            owner = (not ok) and n0.getrawtransaction(wid, True).get("confirmations", 0) >= 1
            return stolen, owner, aid
        # the gate: a W spend shows h_E's partner x16 but not kappa, so P (and its key) alone no longer break the address
        sg, og, wg = attack(Leak, coins["LEAK"][0], True, os.urandom(16))              # P known, kappa guessed
        sa, oa, _ = attack(Gate, coins["GATE"][0], True, Gate.kappa)                    # P known, kappa leaked too
        sb, ob, why = attack(Hid, coins["HID"][0], False, Hid.kappa)                    # kappa leaked, P hidden
        self.check((not sg) and og and sa and (not sb) and ob,
                   f"(5) race against the owner's W spend: P known, kappa guessed -> attacker rejected ({wg}), owner mined ({og}); "
                   f"P and kappa known -> replacement accepted and mined ({sa}); P hidden -> attacker rejected ({why}), owner mined ({ob})")

        failed = [mm for ok, mm in RESULTS if not ok]
        self.log.info(f"{'ALL CHECKS PASSED' if not failed else 'SOME CHECKS FAILED'} ({len(failed)} failed of {len(RESULTS)})")
        assert_equal(failed, [])


if __name__ == "__main__":
    NetTest(__file__).main()
