#!/usr/bin/env python3
"""OP_CHECKSIGQOP (spec draft bip/qop-scripts.md) on the QOP node.
Honest signers; rejections change inputs only."""
import os

from qop_util import (LEAF_TS, OP_CHECKSIGQOP, OUT_SPK, ScriptKey, SparseScriptKey, branch, leaf_hash, new_tx, per_input, program_spk, th)
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.crypto.secp256k1 import G
from test_framework.key import sign_schnorr
from test_framework.messages import COutPoint, CTxOut, ser_compact_size, ser_string
from test_framework.script import (CScript, CScriptOp, OP_2, OP_2DUP, OP_ADD, OP_CHECKSIGVERIFY, OP_DROP, OP_FROMALTSTACK, OP_NIP, OP_NOT,
                                   OP_NUMEQUAL, OP_TOALTSTACK, OP_TRUE, OP_VERIFY, TaprootSignatureHash, taproot_construct)
from test_framework.script_util import script_to_p2wsh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

RESULTS = []
CHK = CScriptOp(OP_CHECKSIGQOP)


class OpTest(BitcoinTestFramework):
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

    def mine(self, tx):
        try:
            self.generateblock(self.nodes[0], "raw(51)", [tx.serialize().hex()]); return True, ""
        except Exception as e:
            return False, str(e)[:150]

    def accept(self, tx):
        r = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        return r["allowed"], r.get("reject-reason", "")

    def run_test(self):
        K1, K2, K3 = ScriptKey(b"k1"), ScriptKey(b"k2"), ScriptKey(b"k3")
        KT = ScriptKey(b"kt", tree_h=4)
        # a one-time key signs one message once: every scenario that signs has a key of its own, and the rejection cases sign
        # with disposable keys (the rule they test fails before the key is compared)
        KA, KB, KC, KH, KD = [ScriptKey(b"2of3 " + t) for t in (b"a", b"b", b"c")] + [ScriptKey(b"hybrid k"), ScriptKey(b"dup3 k")]
        PK = {n: ScriptKey(b"pair " + n.encode()) for n in ("pair_same", "pair_f15", "pair_f16", "pair_f47")}
        disp_n = [0]
        def disp():
            disp_n[0] += 1
            return ScriptKey(b"disposable %d" % disp_n[0])
        x = th(b"hyb", b"x"); X = (x * G).to_bytes_xonly()
        scripts = {
            "single": CScript([K1.pub, CHK]),
            "tree": CScript([KT.pub, CHK]),
            "2of3": CScript([KA.pub, CHK, OP_TOALTSTACK, KB.pub, CHK, OP_FROMALTSTACK, OP_ADD, OP_TOALTSTACK,
                             KC.pub, CHK, OP_FROMALTSTACK, OP_ADD, OP_2, OP_NUMEQUAL]),
            "hybrid": CScript([X, OP_CHECKSIGVERIFY, KH.pub, CHK]),
            "dup3": CScript([OP_2DUP, KD.pub, CHK, OP_VERIFY, OP_2DUP, KD.pub, CHK, OP_VERIFY, KD.pub, CHK]),
            "short": CScript([K1.pub[:47], CHK]),
            "tall": CScript([SparseScriptKey(b"tall", 24, 0x9a5c3e).pub, CHK]),
            "toolong": CScript([SparseScriptKey(b"toolong", 25, 7).pub, CHK]),
            "short_not": CScript([K1.pub[:47], CHK, OP_NOT]),
            "long_not": CScript([K1.pub + b"\x00", CHK, OP_NOT]),
            "drop": CScript([OP_DROP, OP_TRUE]),
        }
        def flip(b, i):
            b = bytearray(b); b[i] ^= 1; return bytes(b)
        # one signature checked against K, then against K' (bip/qop-scripts.md cache digest must cover all 48 key bytes)
        for kname, k2 in [("pair_same", PK["pair_same"].pub), ("pair_f15", flip(PK["pair_f15"].pub, 15)), ("pair_f16", flip(PK["pair_f16"].pub, 16)), ("pair_f47", flip(PK["pair_f47"].pub, 47))]:
            scripts[kname] = CScript([OP_2DUP, PK[kname].pub, CHK, OP_VERIFY, k2, CHK, OP_NIP])
        sib = {k: os.urandom(32) for k in scripts}
        spk = {k: program_spk(branch(leaf_hash(LEAF_TS, bytes(s)), sib[k])) for k, s in scripts.items()}
        coins = {k: [self.fund(spk[k]) for _ in range(3)] for k in scripts}
        tr = taproot_construct(bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"),
                               [("s", CScript([CHK]))])
        v1coin = self.fund(tr.scriptPubKey)
        wsh_script = CScript([CHK, OP_NOT])
        wsh_coin = self.fund(script_to_p2wsh_script(wsh_script))
        self.generatetodescriptor(self.nodes[0], COINBASE_MATURITY, "raw(51)")

        def spend(name, items_fn, coin_i=0):
            coin = coins[name][coin_i]; s = scripts[name]
            tx = new_tx([coin], 30_000)
            m = TaprootSignatureHash(tx, [coin[1]], 0, 0, scriptpath=True, leaf_script=s, leaf_ver=LEAF_TS, codeseparator_pos=0xffffffff)
            tx.wit.vtxinwit[0].scriptWitness.stack = items_fn(m) + [bytes(s), bytes([LEAF_TS | 1]) + sib[name]]
            return tx

        def sized(tx):
            return per_input(tx.wit.vtxinwit[0].scriptWitness.stack)

        t1 = spend("single", lambda m: K1.sig_path(m)); r1 = self.mine(t1)
        self.check(r1[0] and sized(t1) == 130.0, f"(1) single key in a script: {sized(t1):.2f} vB (prediction 130.00), mined {r1}")
        t2 = spend("tree", lambda m: KT.sig_path(m, j=9)); r2 = self.mine(t2)
        self.check(r2[0] and sized(t2) == 147.0, f"(2) tree key h=4, j=9: {sized(t2):.2f} vB (prediction 147.00), mined {r2}")
        t3 = spend("2of3", lambda m: [b"", b""] + KB.sig_path(m) + KA.sig_path(m)); r3 = self.mine(t3)
        self.check(r3[0] and sized(t3) == 225.0, f"(3) 2-of-3, keys 1 and 2: {sized(t3):.2f} vB (prediction 225.00), mined {r3}")
        t4 = spend("hybrid", lambda m: KH.sig_path(m) + [sign_schnorr(x.to_bytes(32, "big"), m)]); r4 = self.mine(t4)
        self.check(r4[0] and sized(t4) == 154.75, f"(4) hybrid Schnorr + QOP: {sized(t4):.2f} vB (prediction 154.75), mined {r4}")

        def wrong_key(m):
            return disp().sig_path(m)                 # another key's signature against K1's key
        def txwide(m):
            return disp().sig_path(m, 0x04)
        rej = [("wrong key", self.accept(spend("single", wrong_key, 1)), "QOP one-time signature invalid"),
               ("hash type 0x04 in a script", self.accept(spend("single", txwide, 1)), "QOP one-time signature invalid"),
               ("47-byte pubkey", self.accept(spend("short", lambda m: disp().sig_path(m))), "QOP one-time signature invalid"),
               ("one signature checked 3 times", self.accept(spend("dup3", lambda m: KD.sig_path(m))), "signature validation relative to witness weight"),
               ("2-of-3 with no signatures", self.accept(spend("2of3", lambda m: [b""] * 6, 1)), "")]
        self.check(all((not r[0]) and w.lower() in r[1].lower() for _, r, w in rej), "(5) rejected: " + "; ".join(f"{n} ({r[1]})" for n, r, _ in rej))

        # (6) witness v1: 0xbb stays OP_SUCCESS
        tx = new_tx([v1coin], 30_000)
        leaf = tr.leaves["s"]
        ctrl = bytes([leaf.version + tr.negflag]) + tr.internal_pubkey + leaf.merklebranch
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(leaf.script), ctrl]
        pol = self.accept(tx); con = self.mine(tx)
        self.check((not pol[0]) and con[0], f"(6) witness v1 script with 0xbb: policy rejects ({pol[1]}), consensus accepts (mined {con[0]})")

        # (7) and (8): the longest opcode path, and one level more
        tall_key = SparseScriptKey(b"tall", 24, 0x9a5c3e)
        t7 = spend("tall", lambda m: tall_key.sig_path(m)); r7 = self.mine(t7)
        self.check(r7[0] and len(t7.wit.vtxinwit[0].scriptWitness.stack[1]) == 388 and sized(t7) == 227.5,
                   f"(7) opcode tree h=24 (388-byte path): {sized(t7):.2f} vB (prediction 227.50), mined {r7}")
        long_key = SparseScriptKey(b"toolong", 25, 7)
        r8 = self.accept(spend("toolong", lambda m: long_key.sig_path(m)))
        disp_long = SparseScriptKey(b"toolong disposable", 25, 7)       # the path is refused before any key is compared
        r8c = self.mine(spend("toolong", lambda m: disp_long.sig_path(m), 1))
        self.check((not r8[0]) and "bad-witness-nonstandard" in r8[1] and (not r8c[0]) and "wrong shape" in r8c[1],
                   f"(8) h=25 path (404 bytes) rejected by policy ({r8[1]}) and by consensus ({r8c[1][:90]})")

        # (9) mutation follow-up: each check pins a rule that a surviving mutant broke
        tw = new_tx([wsh_coin], 30_000); tw.wit.vtxinwit[0].scriptWitness.stack = [b"", b"", bytes(48), bytes(wsh_script)]
        r9 = [("47-byte key, empty signature, then OP_NOT", self.mine(spend("short_not", lambda m: [b"", b""])), "QOP one-time signature invalid"),
              ("49-byte key, empty signature, then OP_NOT", self.mine(spend("long_not", lambda m: [b"", b""])), "QOP one-time signature invalid"),
              ("0x04 on a signature over the all-zero message", self.mine(spend("single", lambda m: disp().sig_path(bytes(32), 0x04), 2)),
               "QOP one-time signature invalid"),
              ("two stack items under the opcode", self.mine(spend("single", lambda m: disp().sig_path(m)[:1], 2)),
               "Operation not valid with the current stack size"),
              ("0xbb executed in a P2WSH script", self.mine(tw), "Opcode missing or not understood")]
        self.check(all((not r[0]) and w in r[1] for _, r, w in r9), "(9) consensus rejects with the expected error: " + "; ".join(f"{n} ({r[1][:90]})" for n, r, _ in r9))

        # (10) mutation run 3 follow-up: the cache digest, the exact validation budget, the 388-byte item limit
        def budget(stack):
            return len(ser_compact_size(len(stack))) + sum(len(ser_string(x)) for x in stack) + 50
        def padded(name, coin_i, target=None, pad=200):
            def items(m):
                sp = PK[name].sig_path(m)
                if target is None:
                    return [bytes(pad)] + sp
                base = budget([b""] + sp + [bytes(scripts[name]), bytes([LEAF_TS | 1]) + sib[name]])   # with an empty pad item
                return [bytes(target - base)] + sp
            return spend(name, items, coin_i)
        def bud(tx):
            return budget(tx.wit.vtxinwit[0].scriptWitness.stack)
        t630, t629 = padded("pair_same", 0, 630), padded("pair_same", 0, 629)     # one coin: the same message, the same signature
        r630, r629 = self.accept(t630), self.accept(t629)
        self.check(bud(t630) == 630 and r630[0] and bud(t629) == 629 and (not r629[0]) and "relative to witness weight" in r629[1],
                   f"(10a) two opcode checks (630 units): budget exactly 630 accepted ({r630}), 629 rejected ({r629[1]})")
        rf = [(k, self.accept(padded(k, 0)), "QOP one-time signature invalid") for k in ("pair_f15", "pair_f16", "pair_f47")]
        self.check(all((not r[0]) and w in r[1] for _, r, w in rf),
                   "(10b) the same signature against K, then K with byte 15, 16 or 47 flipped: rejected, not served from the cache: "
                   + "; ".join(f"{k} ({r[1]})" for k, r, _ in rf))
        td388 = spend("drop", lambda m: [bytes(388)], 0); td389 = spend("drop", lambda m: [bytes(389)], 1)
        r388, r389 = self.accept(td388), self.accept(td389)
        self.check(r388[0] and (not r389[0]) and "bad-witness-nonstandard" in r389[1],
                   f"(10c) v3 tapscript stack item of 388 bytes is standard ({r388}); 389 bytes is not ({r389[1]})")

        failed = [mm for ok, mm in RESULTS if not ok]
        self.log.info(f"{'ALL CHECKS PASSED' if not failed else 'SOME CHECKS FAILED'} ({len(failed)} failed of {len(RESULTS)})")
        assert_equal(failed, [])


if __name__ == "__main__":
    OpTest(__file__).main()
