#!/usr/bin/env python3
"""Structure-aware differential fuzz: the QOP node (consensus, via generateblock), the Python reference (reference/python/qop_ref.py)
and, when QOP_RUST_BIN is set, the clean-room Rust verifier must agree on every generated transaction.
Honest transactions mix version 1 key-path inputs with version 3 inputs of every kind (E, W single and tree, tapscript with
OP_CHECKSIGQOP, unknown leaf versions, followers behind a transaction-wide lead), with annexes, every hash type, deep address
trees and tall W trees. About 70% are then mutated after honest signing (witness bytes, or the transaction around them).
The reference and the Rust verifier look at version 3 inputs only, so the generator re-verifies the version 1 inputs itself
(BIP 340 over BIP 341's message) and folds that into their verdicts. Disagreements are written to fuzz_disagreements.json.
Dated-form spends (spec 3.2.1) are part of the mix: valid ones, every item of one mutated, creation heights of the spent coins at
T - 102 .. T - 98 for the lead and its followers and spends at heights T - 2 .. T + 2, dated leads beside ordinary and E inputs. The dated trees come from the cache
(QOP_DATED_CACHE) and every dated signature takes a day key of its own; mutations edit bytes only.
Seed and case count come from QOP_FUZZ_SEED / QOP_FUZZ_N."""
import hashlib
import json
import os
import random
import subprocess
import sys
import time

sys.path.insert(0, os.environ.get("QOP_REF_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reference", "python")))
import qop_ref  # noqa: E402
import qop_sign  # noqa: E402

from qop_util import (e_leaf_hash, sib, LEAF_E, LEAF_TS, LEAF_W, OP_CHECKSIGQOP, ORDER, OUT_SPK, TXWIDE, ScriptKey, SparseScriptKey, SparseWTree, WKey, WTree,  # noqa: E402
                       branch, e_pub, e_sign, leaf_hash, mutate_dated, program_spk, tagged, th, txwide_msg)
from test_framework.blocktools import COINBASE_MATURITY  # noqa: E402
from test_framework.crypto.secp256k1 import G  # noqa: E402
from test_framework.key import compute_xonly_pubkey, sign_schnorr, tweak_add_privkey, verify_schnorr  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, ser_compact_size, ser_string, tx_from_hex  # noqa: E402
from test_framework.script import (CScript, CScriptOp, OP_2DUP, OP_ADD, OP_CHECKSIGVERIFY, OP_FROMALTSTACK, OP_NUMEQUAL, OP_TOALTSTACK,  # noqa: E402
                                   OP_VERIFY, TaprootSignatureHash, taproot_construct)
from test_framework.authproxy import JSONRPCException  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.util import assert_equal  # noqa: E402

CHK = CScriptOp(OP_CHECKSIGQOP)
HT_CHOICES = [None, None, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83]
VALID_HT = (0x01, 0x02, 0x03, 0x81, 0x82, 0x83)
TRUE_SPK = b"\x51"
NOT_UNK = (LEAF_TS, LEAF_E, LEAF_W)
VERSIONS = [1, 2, 2, 3, 0x7fffffff, 0x80000000, 0xffffffff]     # the framework keeps the version unsigned
SEQS = [0xffffffff, 0xfffffffe, 0xfffffffd, 0x80000000]


def fold(h, sibs):
    for s in sibs:
        h = branch(h, s)
    return h


def txw(tx, spent):
    """qop_util.txwide_msg packs the version signed (spec 11.6); the framework keeps it unsigned."""
    v = tx.version
    tx.version = v - 2 ** 32 if v >= 2 ** 31 else v
    try:
        return txwide_msg(tx, spent)
    finally:
        tx.version = v


def wit_size(items):
    """Serialized size of a witness stack (BIP 342 budget base)."""
    return len(ser_compact_size(len(items))) + sum(len(ser_string(x)) for x in items)


class FAddr:
    """E/W address (spec 1, 3.1, 3.2): E under its own random siblings, W under another set, the two subtrees joined at the root.
    E's control block holds W's subtree hash, W's holds E's, so W's keys are derived last, from the whole sibling list of its
    control block (spec 3.2). w_form: single, dense (2^h keys) or sparse (one real key of a height h tree)."""
    def __init__(self, tag, rng, w_form, p, q, h=0, j=0):
        self.x = th(b"QOP fuzz E", tag)
        P = e_pub(self.x)
        e_sibs = [rng.randbytes(32) for _ in range(p)]
        w_sibs = [rng.randbytes(32) for _ in range(q)]
        kappa = tagged(b"QOP fuzz kappa", tag)[:16]
        t_e = fold(e_leaf_hash(P, kappa), e_sibs)
        c1 = b"".join(w_sibs) + t_e
        seed = b"QOP fuzz W " + tag
        self.w_form, self.h, self.j = w_form, h, j
        if w_form == "single":
            self.W = WKey(seed, c1)
            content = self.W.key
        elif w_form == "dense":
            self.W = WTree(seed, c1, h)
            content = self.W.content
        else:
            self.W = SparseWTree(seed, c1, h, j)
            content = self.W.content
        w_leaf = leaf_hash(LEAF_W, content)
        t_w = fold(sib(w_leaf[:16]), w_sibs)                # W enters its subtree through H_QOP/sib
        self.spk = bytes(program_spk(branch(t_e, t_w)))
        # E: the 33-byte pair form when W is its only sibling, else the tree form (17 + 32 d bytes)
        self.e_ctrl = bytes([LEAF_E | 1]) + kappa + (w_leaf[:16] if p == 0 and q == 0 else b"".join(e_sibs) + t_w)
        self.w_ctrl = bytes([LEAF_W | 1]) + c1
        self.m_e, self.m_w = p + 1, q + 1

    def e_wit(self, m, ht=None):
        return [e_sign(self.x, m, self.e_ctrl, ht), self.e_ctrl]

    def w_wit(self, m, ht=None):
        if self.w_form == "single":
            return [self.W.sign(m, ht), self.w_ctrl]
        if self.w_form == "dense":
            return [self.W.keys[self.j].sign(m, ht), self.W.path(self.j), self.w_ctrl]
        return [self.W.sign(m, ht), self.W.path(), self.w_ctrl]


class Slot:
    """One input: kind (v1, E, W, TS, UNK, WSH), role (single, lead, follower), the address object, annex, expectation flag."""
    def __init__(self, kind, role="single"):
        self.kind, self.role = kind, role
        self.addr = None
        self.spk = b""
        self.annex = None
        self.ok = True          # the generator's own expectation for this input alone
        self.grp = None
        self.tags = set()
        self.aidx = None        # dated: index of its address; day and horizon T once planned


class QOPFuzz(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    # ---- funding: one anyone-can-spend chain, one output per coin ----
    def fund(self, spks, values):
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(self.chg)]
        tx.vout = [CTxOut(v, s) for v, s in zip(values, spks)]
        self.chg_val -= sum(values)
        tx.vout.append(CTxOut(self.chg_val, TRUE_SPK))
        self.tick()
        self.generateblock(self.nodes[0], "raw(51)", [tx.serialize().hex()])
        t = tx.txid_int
        self.chg = COutPoint(t, len(spks))
        hgt = self.nodes[0].getblockcount()
        for k in range(len(spks)):
            self.hmap[(t, k)] = hgt
        return [(COutPoint(t, k), tx.vout[k]) for k in range(len(spks))]

    def tick(self):
        """Mock time runs ahead of the chain, so tens of thousands of blocks stay inside the two-hour future limit."""
        self.nodes[0].setmocktime(self.t_base + 3 * self.nodes[0].getblockcount())

    def mine_to(self, height):
        node = self.nodes[0]
        if height > node.getblockcount():
            self.tick()
            self.generatetodescriptor(node, height - node.getblockcount(), "raw(51)", sync_fun=self.no_op)

    def run_test(self):
        node = self.nodes[0]
        seed = int(os.environ.get("QOP_FUZZ_SEED", "1")); n_cases = int(os.environ.get("QOP_FUZZ_N", "100"))
        rng = random.Random(seed)
        self.hmap = {}
        self.t_base = int(time.time())
        # Dated addresses: the first two have trees in the cache already (the dated functional test's, and the host vectors' honest
        # base), the others are this test's own. Days 0 to 10 are taken by those two, so the fuzz signs at day 11 and later
        # (horizon T = 144 t on this chain, B0 = 0). Every dated owner (a single or a lead) takes an (address, window) pair never
        # used before: one day key, one signature.
        def sk_of(tag):
            return int.from_bytes(hashlib.sha256(b"host-vec-sk-" + tag).digest(), "big") % (2 ** 255) + 1
        DADDR = [qop_sign.Address(0x7ea1, b"dated functional test", 2), qop_sign.Address(sk_of(b"dated-form"), b"host-vec-seed-dated-form", 2),
                 qop_sign.Address(sk_of(b"fuzz-dated-3"), b"fuzz-dated-seed-3", 2), qop_sign.Address(sk_of(b"fuzz-dated-4"), b"fuzz-dated-seed-4", 2)]
        KD = len(DADDR)
        DAY0 = 11
        cur = [-1]              # the open dated window: its coins are funded (heights T-102 .. T-98) and the tip is at T - 3 or later
        day_used = set()        # (address index, window) pairs that have signed
        bank = {}               # (window, address index, d) -> unspent coins created at height T + d, T = 144 (DAY0 + window)
        # warm: before half the mutated cases, the honest transaction is checked first, which stores its checks in the
        # signature cache; the mutated one must then be judged again, not served from the cache.
        # Its own RNG, so a seed builds the same cases with or without it.
        warm_rng = random.Random(seed ^ 0x5741524D)
        self.log.info(f"seed {seed}, {n_cases} cases")
        # Fund the anyone-can-spend chain from 300 mature coinbases (about 11,250 BTC on regtest, enough for several
        # hundred thousand cases; one 50 BTC coinbase ran out near case 3,600).
        self.tick()
        hashes = self.generatetodescriptor(node, COINBASE_MATURITY + 300, "raw(51)")[:300]
        pool = CTransaction()
        pool.version = 2
        total = 0
        for h in hashes:
            cb = node.getblock(h, 2)["tx"][0]
            pool.vin.append(CTxIn(COutPoint(int(cb["txid"], 16), 0)))
            total += int(round(cb["vout"][0]["value"] * 100_000_000))
        self.chg_val = total - 1_000_000
        pool.vout = [CTxOut(self.chg_val, TRUE_SPK)]
        self.generateblock(node, "raw(51)", [pool.serialize().hex()])
        self.chg = COutPoint(pool.txid_int, 0)
        rust_bin = os.environ.get("QOP_RUST_BIN")
        # A dated window w has horizon T = 144 (DAY0 + w). Its coins are created at heights T-102 .. T-98 (T - 100 and two either side)
        # when the window opens, and the chain is then taken to T - 3, so the first spends come at T - 2 and later: both halves of
        # the dated rule (spend at T or above, coins at T - 100 or below) are met and missed by a few blocks. A window ends when its
        # four (address, window) day keys are used; the next window opens at the next day the chain has not passed.
        def open_window():
            w = cur[0] + 1
            while 144 * (DAY0 + w) - 103 < node.getblockcount():
                w += 1
            T = 144 * (DAY0 + w)
            for d in (-2, -1, 0, 1, 2):
                self.mine_to(T - 100 + d - 1)
                assert node.getblockcount() == T - 100 + d - 1
                spks = [a.spk for a in DADDR for _ in range(12)]
                cs = self.fund(spks, [rng.randint(150_000, 400_000) for _ in spks])
                for ai in range(KD):
                    bank[(w, ai, d)] = cs[12 * ai:12 * (ai + 1)]
            self.mine_to(T - 3)
            cur[0] = w
        cnt = [0]

        def uniq(what):
            cnt[0] += 1
            return b"fz %d %d %s" % (seed, cnt[0], what)

        # ---- address builders ----
        def make_efaddr():
            r = rng.random()
            if r < 0.5:
                p = q = 0
            elif r < 0.8:
                p, q = rng.randint(0, 5), rng.randint(0, 5)
            else:
                p, q = rng.choice([126, rng.randint(0, 126)]), rng.randint(0, 3)
                if rng.random() < 0.5:
                    p, q = q, p
            r = rng.random()
            if r < 0.08:
                return FAddr(uniq(b"a"), rng, "single", p, q)       # the single form no longer spends; the model expects a failure
            if r < 0.6:
                h = rng.randint(1, 2)
                return FAddr(uniq(b"a"), rng, "dense", p, q, h, rng.randrange(2 ** h - 1))     # ordinary positions only
            h = rng.choice([24, rng.randint(1, 24)])
            return FAddr(uniq(b"a"), rng, "sparse", p, q, h, rng.choice([2 ** h - 1, 0, rng.randrange(2 ** h)]))

        def rand_sibs():
            m = rng.choice([0, 1, 2, rng.randint(0, 6), rng.randint(0, 128)])
            return [rng.randbytes(32) for _ in range(m)]

        def rand_key(tag):
            if rng.random() < 0.5:
                h = rng.choice([None, 1, 2])
                k = ScriptKey(tag, tree_h=h)
                return k, (lambda m, ht, k=k: k.sig_path(m, ht, j=rng.randrange(2 ** k.tree_h)) if k.tree_h else k.sig_path(m, ht))
            h = rng.choice([24, rng.randint(1, 24)])
            k = SparseScriptKey(tag, h, rng.choice([0, 2 ** h - 1, rng.randrange(2 ** h)]))
            return k, (lambda m, ht, k=k: k.sig_path(m, ht))

        def make_ts(s):
            """Tapscript spend: k-of-n OP_CHECKSIGQOP (n <= 5), a hybrid with a Schnorr check, or one signature checked r times."""
            tag = uniq(b"ts")
            mode = rng.choice(["kofn", "kofn", "hyb", "budget", "budget"])
            keys = [rand_key(tag + b" %d" % i) for i in range(1 if mode != "kofn" else rng.randint(1, 5))]
            s.mode, s.keys = mode, keys
            n = len(keys)
            s.k = rng.randint(1, n)
            s.x = th(b"QOP fuzz hyb", tag)
            s.sibs = rand_sibs()
            s.ctrl_len = 1 + 32 * len(s.sibs)
            s.ht_pick = None
            s.r = 1

            def script_for(r):
                if mode == "budget":
                    ops = []
                    for _ in range(r - 1):
                        ops += [OP_2DUP, keys[0][0].pub, CHK, OP_VERIFY]
                    return CScript(ops + [keys[0][0].pub, CHK])
                if mode == "hyb":
                    return CScript([(s.x * G).to_bytes_xonly(), OP_CHECKSIGVERIFY, keys[0][0].pub, CHK])
                ops = [keys[0][0].pub, CHK]
                for kk in keys[1:]:
                    ops += [OP_TOALTSTACK, kk[0].pub, CHK, OP_FROMALTSTACK, OP_ADD]
                if n > 1:
                    ops += [s.k, OP_NUMEQUAL]
                return CScript(ops)
            s.script_for = script_for
            if mode == "budget":
                # dummy witness sizes: pick r around the edge (315 + len(path)//4) r <= 50 + witness size
                ht0 = rng.choice(HT_CHOICES)
                k0 = keys[0][0]
                plen = 4 + 16 * k0.h if hasattr(k0, "h") else (4 + 16 * k0.tree_h if k0.tree_h else 0)

                def wsz(r):
                    return wit_size([bytes(266 + (ht0 is not None)), bytes(plen), bytes(len(script_for(r))), bytes(s.ctrl_len)]
                                    + ([bytes(1)] if s.annex else []))
                rmax = max([r for r in range(1, 60) if (315 + plen // 4) * r <= 50 + wsz(r)] or [1])
                s.r = max(1, rmax + rng.choice([-1, 0, 0, 1, 2]))
                s.edge_ht = ht0
            s.script = bytes(script_for(s.r))
            leaf = leaf_hash(LEAF_TS, s.script)
            s.spk = bytes(program_spk(fold(leaf, s.sibs)))
            s.ctrl = bytes([LEAF_TS | 1]) + b"".join(s.sibs)

        def make_slot(kind, role="single", addr=None):
            s = Slot(kind, role)
            if kind != "WSH" and rng.random() < 0.25:     # annex on any v1 or v3 input, followers included
                s.annex = rand_annex()
            if kind == "v1":
                priv = tagged(b"QOP fuzz v1", uniq(b"v1"))
                xonly = compute_xonly_pubkey(priv)[0]
                info = taproot_construct(xonly)
                s.priv = tweak_add_privkey(priv, info.tweak)
                s.key = info.output_pubkey
                s.spk = bytes(info.scriptPubKey)
            elif kind in ("E", "W"):
                s.addr = addr or make_efaddr()
                s.spk = s.addr.spk
                if kind == "W" and role != "follower" and s.addr.w_form == "single":
                    s.ok = False
            elif kind == "D":
                s.aidx, s.w = addr
                s.addr = DADDR[s.aidx]
                s.spk = s.addr.spk
                s.day = DAY0 + s.w
                s.T = 144 * s.day
            elif kind == "TS":
                make_ts(s)
            elif kind == "UNK":
                s.ver = rng.choice([v for v in range(0, 256, 2) if v not in NOT_UNK])
                s.content = rng.randbytes(rng.randint(0, 80))
                s.extra = [rng.randbytes(rng.randint(0, 40)) for _ in range(rng.choice([0, 0, 1, 2]))]
                s.sibs = rand_sibs()
                s.spk = bytes(program_spk(fold(leaf_hash(s.ver, s.content), s.sibs)))
                s.ctrl = bytes([s.ver | 1]) + b"".join(s.sibs)
            elif kind == "WSH":
                s.spk = bytes(OUT_SPK)
            return s

        def rand_annex():
            return b"\x50" + rng.randbytes(rng.randint(0, 99))

        def pick_owner(used_d):
            """A free (address, window) pair for a dated single or lead, an address not yet used by this transaction; None when all are spent."""
            free = [(a, cur[0]) for a in range(KD) if a not in used_d and (a, cur[0]) not in day_used]
            if not free:
                return None
            a, w = rng.choice(free)
            day_used.add((a, w)); used_d.add(a)
            return a, w

        def plan_dated(slots, values):
            """Take the coins of the dated inputs (a dated single or lead and its followers) from the bank: created at heights
            T-2 .. T+2 around the horizon T of the day the lead signs for."""
            out = {}
            wts = {-2: 30, -1: 40, 0: 12, 1: 11, 2: 7}
            for s in slots:
                if s.kind == "D":
                    ds = [d for d in wts if bank[(s.w, s.aidx, d)]]
                    s.d = rng.choices(ds, [wts[d] for d in ds])[0]
                    out[id(s)] = bank[(s.w, s.aidx, s.d)].pop()
            return out

        # ---- one honest transaction ----
        def build(ci):
            n = rng.randint(2, 8)
            slots = []
            tags = set()
            budget = n
            used_d = set()
            n_groups = rng.choice([0, 0, 1, 1, 1, 2]) if n >= 3 else rng.choice([0, 1])
            groups = []
            for g in range(n_groups):
                if budget < 1:
                    break
                scen = rng.choices(["ok", "follower_first", "two_leads", "no_lead", "other_addr"], [55, 11, 11, 11, 12])[0]
                f = rng.randint(0, 3) if scen in ("ok", "two_leads") else rng.randint(1, 3)
                need = {"ok": 1, "two_leads": 2, "follower_first": 1, "no_lead": 0, "other_addr": 1}[scen]
                if need + f > budget:
                    f = budget - need
                    if f < 1 and scen in ("follower_first", "no_lead", "other_addr"):
                        scen, f = "ok", max(0, f)
                    if need + f > budget:
                        continue
                kind = rng.choice(["E", "W", "E", "W", "D"])
                owner = pick_owner(used_d) if kind == "D" else None
                if kind == "D" and owner is None:
                    kind = "E"
                if kind == "D":
                    if scen == "two_leads":
                        scen, f = "ok", max(f, 1)
                    A = owner
                    B = (rng.choice([a for a in range(KD) if a != A[0]]), cur[0]) if scen == "other_addr" else A
                else:
                    A = make_efaddr()
                    B = make_efaddr() if scen == "other_addr" else A
                members = []
                for _ in range(need):
                    members.append(make_slot(kind, "lead", A))
                for _ in range(f):
                    members.append(make_slot(kind, "follower", B))
                for mem in members:
                    mem.grp = g
                budget -= len(members)
                groups.append((scen, members))
                slots += members
                tags |= {"txwide_" + scen}
            while len(slots) < n:
                kind = rng.choices(["v1", "E", "W", "TS", "UNK", "WSH", "D"], [25, 18, 20, 20, 12, 3, 5])[0]
                owner = pick_owner(used_d) if kind == "D" else None
                if kind == "D" and owner is None:
                    kind = "E"
                if kind == "WSH" and len(slots) == n - 1 and all(x.kind == "WSH" for x in slots):
                    kind = "v1"
                addr = None
                if kind == "D":
                    addr = owner
                if kind == "E":
                    prior = [x for x in slots if x.kind == "E" and x.role == "single"]
                    addr = prior[0].addr if prior and rng.random() < 0.25 else None
                slots.append(make_slot(kind, "single", addr))
            rng.shuffle(slots)
            for scen, members in groups:
                pos = sorted(slots.index(m) for m in members)
                leads = [m for m in members if m.role == "lead"]
                fols = [m for m in members if m.role == "follower"]
                ordered = fols + leads if scen == "follower_first" else leads + fols
                for p, m in zip(pos, ordered):
                    slots[p] = m
            # funding
            values = [rng.randint(150_000, 400_000) for _ in slots]
            coin_of = plan_dated(slots, values)
            rest = [s for s in slots if id(s) not in coin_of]
            if rest:
                for s, c in zip(rest, self.fund([s.spk for s in rest], [values[slots.index(s)] for s in rest])):
                    coin_of[id(s)] = c
            coins = [coin_of[id(s)] for s in slots]
            values = [c[1].nValue for c in coins]
            fee = 100_000
            tx = CTransaction()
            tx.version = rng.choice(VERSIONS)
            tx.nLockTime = rng.choice([0, 0, rng.randint(1, 100)])
            tx.vin = [CTxIn(c[0], nSequence=rng.choice(SEQS) if rng.random() < 0.5 else (0x80000000 | rng.randrange(2 ** 31))) for c in coins]
            nouts = rng.randint(1, len(slots) + 1)
            total = sum(values) - fee
            cuts = sorted(rng.sample(range(1000, total - 1000 * nouts, 7), nouts - 1)) if nouts > 1 else []
            amts = [b - a for a, b in zip([0] + cuts, cuts + [total])]
            out_spks = [bytes(OUT_SPK), TRUE_SPK, b"\x00\x14" + rng.randbytes(20), b"\x53\x20" + rng.randbytes(32), b"\x51\x20" + rng.randbytes(32)]
            tx.vout = [CTxOut(a, rng.choice(out_spks)) for a in amts]
            tx.wit.vtxinwit = [CTxInWitness() for _ in slots]
            spent = [c[1] for c in coins]
            for i, s in enumerate(slots):
                if s.annex:
                    tx.wit.vtxinwit[i].scriptWitness.stack = [b"", s.annex]
            for i, s in enumerate(slots):
                tx.wit.vtxinwit[i].scriptWitness.stack = sign_slot(s, tx, spent, i, nouts)
            for s in slots:
                tags |= {s.kind if s.kind not in ("E", "W") or s.role == "single" else s.kind + "_" + s.role}
                if s.annex:
                    tags.add("annex")
                if s.kind in ("E", "W"):
                    a = s.addr
                    if a.w_form != "single":
                        tags.add("Wtree" if a.w_form == "dense" else "Wsparse")
                    if max(a.m_e, a.m_w) > 8:
                        tags.add("deep")
                tags |= s.tags
                if s.kind == "TS":
                    tags.add("TS_" + s.mode)
            facts, ok = {}, all(s.ok for s in slots)
            for i, s in enumerate(slots):
                if s.role == "lead":
                    ok = ok and s.spk not in facts
                    facts[s.spk] = i
            for i, s in enumerate(slots):
                if s.role == "follower":
                    ok = ok and s.spk in facts and facts[s.spk] < i
            # dated rule (spec 3.2.1, section 5): the spend (the next block) is at height T or above, and the coin of a dated spend, and
            # of each follower of a dated lead, was created at T - 100 or below, T the horizon of the lead's day
            spend_h = node.getblockcount() + 1
            for i, s in enumerate(slots):
                if s.kind == "D" and s.role != "follower":
                    h = self.hmap[(coins[i][0].hash, coins[i][0].n)]
                    tags.add("D_" + s.role)
                    tags.add("age_ok" if h <= s.T - 100 else "age_late")
                    tags.add("spend_ok" if spend_h >= s.T else "spend_early")
                    ok = ok and h <= s.T - 100 and spend_h >= s.T
                    if s.role == "lead":
                        for j, f in enumerate(slots):
                            if f.role == "follower" and f.spk == s.spk and j > i:
                                hf = self.hmap[(coins[j][0].hash, coins[j][0].n)]
                                tags.add("D_follower_ok" if hf <= s.T - 100 else "D_follower_late")
                                ok = ok and hf <= s.T - 100
            if ok and any(s.kind == "D" for s in slots):
                tags.add("D_expect_valid")
            return tx, coins, slots, tags, ok

        def pick_ht(s, i, nouts):
            ht = rng.choice(HT_CHOICES)
            if ht and (ht & 3) == 3 and i >= nouts:
                if rng.random() < 0.85:
                    ht = rng.choice([None, 0x01, 0x02, 0x81, 0x82])
                else:
                    s.ok = False
                    s.tags.add("single_nooutput")
            return ht

        def sign_slot(s, tx, spent, i, nouts):
            ann = s.annex
            if s.kind == "WSH":
                return [bytes(CScript([1]))]
            if s.role == "follower":
                st = [b"\x04"]
            elif s.kind == "v1":
                ht = pick_ht(s, i, nouts)
                m = TaprootSignatureHash(tx, spent, ht or 0, i, scriptpath=False, annex=ann)
                st = [sign_schnorr(s.priv, m) + (bytes([ht]) if ht else b"")]
            elif s.kind in ("E", "W", "D"):
                ht = TXWIDE if s.role == "lead" else pick_ht(s, i, nouts)
                m = txw(tx, spent) if ht == TXWIDE else TaprootSignatureHash(tx, spent, ht or 0, i, scriptpath=False, annex=ann)
                st = (s.addr.e_wit(m, ht) if s.kind == "E" else s.addr.w_wit(m, ht) if s.kind == "W"
                      else s.addr.dated_witness(m, 0, s.day, ht or 0))
            elif s.kind == "TS":
                def msg(ht):
                    return TaprootSignatureHash(tx, spent, ht or 0, i, scriptpath=True, leaf_script=s.script, leaf_ver=LEAF_TS,
                                                codeseparator_pos=0xffffffff, annex=ann)
                if s.mode == "budget":
                    ht = s.edge_ht
                    if ht and (ht & 3) == 3 and i >= nouts:
                        s.ok = False
                    st = s.keys[0][1](msg(ht), ht) + [s.script, s.ctrl]
                    if ann:
                        st = st + [ann]
                    fits = (315 + len(st[1]) // 4) * s.r <= 50 + wit_size(st)   # qop-scripts section 1: the path is charged
                    s.tags.add("budget_in" if fits else "budget_over")
                    s.ok = s.ok and fits
                    return st
                signers = rng.sample(range(len(s.keys)), s.k) if s.mode == "kofn" else [0]
                items = []
                for idx in range(len(s.keys) - 1, -1, -1):
                    if idx in signers:
                        ht = pick_ht(s, i, nouts)
                        items += s.keys[idx][1](msg(ht), ht)
                    else:
                        pad = rng.randbytes(rng.choice([0, 0, rng.randint(0, 30)]))
                        if pad:   # qop-scripts section 1: an empty sig fails unless its path is empty too
                            s.ok = False
                            s.tags.add("dissat_path")
                        items += [b"", pad]
                if s.mode == "hyb":
                    ht = pick_ht(s, i, nouts)
                    items.append(sign_schnorr(s.x.to_bytes(32, "big"), msg(ht)) + (bytes([ht]) if ht else b""))
                st = items + [s.script, s.ctrl]
            else:   # UNK
                st = list(s.extra) + [s.content, s.ctrl]
            if ann:
                st = st + [ann]
            return st

        # ---- independent check of the version 1 inputs ----
        def v1_ok(tx, spent):
            for i, o in enumerate(spent):
                spk = bytes(o.scriptPubKey)
                if not (len(spk) == 34 and spk[0] == 0x51 and spk[1] == 0x20):
                    continue
                st = list(tx.wit.vtxinwit[i].scriptWitness.stack)
                ann = None
                if len(st) >= 2 and len(st[-1]) > 0 and st[-1][0] == 0x50:
                    ann = st[-1]
                    st = st[:-1]
                if len(st) != 1 or len(st[0]) not in (64, 65):
                    return False
                sig = st[0]
                ht = 0
                if len(sig) == 65:
                    ht = sig[64]
                    if ht not in VALID_HT:
                        return False
                if ht and (ht & 3) == 3 and i >= len(tx.vout):
                    return False
                m = TaprootSignatureHash(tx, spent, ht, i, scriptpath=False, annex=ann)
                if not verify_schnorr(spk[2:], sig[:64], m):
                    return False
            return True

        # ---- mutations (after honest signing) ----
        def mutate_witness(tx, k):
            st = tx.wit.vtxinwit[k].scriptWitness.stack
            op = rng.choice(["flip", "flip", "flip", "trunc", "extend", "drop", "insert04", "swap", "ctrlbyte", "hashtype", "none",
                             "duptype", "extraitem", "rx", "s_n", "inf"])
            if op == "flip" and st:
                j = rng.randrange(len(st))
                if st[j]:
                    b = bytearray(st[j]); p = rng.randrange(len(b)); b[p] ^= 1 << rng.randrange(8); st[j] = bytes(b)
            elif op == "trunc" and st:
                j = rng.randrange(len(st)); st[j] = st[j][:-1]
            elif op == "extend" and st:
                j = rng.randrange(len(st)); st[j] = st[j] + bytes([rng.randrange(256)])
            elif op == "drop" and st:
                del st[rng.randrange(len(st))]
            elif op == "insert04":
                st.insert(rng.randrange(len(st) + 1), b"\x04")
            elif op == "swap" and len(st) >= 2:
                i, j = rng.sample(range(len(st)), 2); st[i], st[j] = st[j], st[i]
            elif op == "ctrlbyte" and st:
                c = bytearray(st[-1])
                if c:
                    c[0] = rng.choice([0xe2, 0xe3, 0xe4, 0xe5, 0xc1, 0xc0, 0xe7, rng.randrange(256)]); st[-1] = bytes(c)
            elif op == "hashtype" and st and len(st[0]) in (64, 65, 266, 267):
                base = 64 if len(st[0]) in (64, 65) else 266
                st[0] = st[0][:base] + bytes([rng.choice([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x81, 0x82, 0x83, 0x84])])
            # shapes from the H4 survivors: doubled hash type byte, an extra item before the control
            # block, an R_x with no curve point or not below p, s = n
            elif op == "duptype" and st and len(st[0]) in (65, 267):
                st[0] = st[0] + st[0][-1:]
            elif op == "extraitem" and len(st) >= 2:
                st.insert(len(st) - 1, rng.choice([b"\x01", b"", rng.randbytes(rng.choice([1, 4, 20, 36]))]))
            elif op == "rx" and st and len(st[0]) in (64, 65):
                st[0] = rng.choice([(5).to_bytes(32, "big"), b"\xff" * 32, rng.randbytes(32)]) + st[0][32:]
            elif op == "s_n" and st and len(st[0]) in (64, 65):
                st[0] = st[0][:32] + rng.choice([ORDER, ORDER + 1, 2 ** 256 - 1]).to_bytes(32, "big") + st[0][64:]
            elif op == "inf" and st and len(st[0]) in (64, 65):
                k = rng.randrange(1, ORDER)
                k = k if (k * G).y.is_even() else ORDER - k            # R = kG, s = k: the recovered key is infinity
                st[0] = (k * G).to_bytes_xonly() + k.to_bytes(32, "big") + st[0][64:]
            return "w_" + op

        def mutate(tx, coins, slots):
            n = len(tx.vin)
            ops = []
            for _ in range(rng.choice([1, 1, 1, 2])):
                # recomputed per op: "reorder" permutes slots, and a stale list would aim v3/v1 mutations at the WSH input
                real = [i for i, s in enumerate(slots) if s.kind != "WSH"]
                op = rng.choice(["witness"] * 5 + ["dated"] * 3 + ["reorder", "dropwit", "dupwit", "swapwit", "annex", "annex", "amount", "sequence",
                                                   "locktime", "version", "outspk", "qop_ht04"])
                if op == "dated":
                    dat = [i for i, s in enumerate(slots) if s.kind == "D" and s.role != "follower"]
                    op = "witness" if not dat else op
                    if dat:
                        ops.append(mutate_dated(tx.wit.vtxinwit[rng.choice(dat)].scriptWitness.stack, rng))
                if op == "witness":
                    ops.append(mutate_witness(tx, rng.choice(real)))
                elif op == "dated":
                    pass
                elif op == "reorder":
                    perm = list(range(n)); rng.shuffle(perm)
                    if perm == list(range(n)):
                        perm[0], perm[1] = perm[1], perm[0]
                    tx.vin = [tx.vin[p] for p in perm]
                    tx.wit.vtxinwit = [tx.wit.vtxinwit[p] for p in perm]
                    coins[:] = [coins[p] for p in perm]
                    slots[:] = [slots[p] for p in perm]
                    ops.append(op)
                elif op == "dropwit":
                    tx.wit.vtxinwit[rng.choice(real)].scriptWitness.stack = []
                    ops.append(op)
                elif op in ("dupwit", "swapwit") and len(real) >= 2:
                    a, b = rng.sample(real, 2)
                    wa, wb = tx.wit.vtxinwit[a].scriptWitness.stack, tx.wit.vtxinwit[b].scriptWitness.stack
                    if op == "dupwit":
                        tx.wit.vtxinwit[b].scriptWitness.stack = list(wa)
                    else:
                        tx.wit.vtxinwit[a].scriptWitness.stack, tx.wit.vtxinwit[b].scriptWitness.stack = wb, wa
                    ops.append(op)
                elif op == "annex":
                    have = [i for i in real if len(tx.wit.vtxinwit[i].scriptWitness.stack) >= 2
                            and tx.wit.vtxinwit[i].scriptWitness.stack[-1][:1] == b"\x50"]
                    if have and rng.random() < 0.75:
                        st = tx.wit.vtxinwit[rng.choice(have)].scriptWitness.stack
                        a = bytearray(st[-1]); how = rng.choice(["flip", "flip", "append", "cut", "prefix", "remove"])
                        if how == "flip" and len(a) > 1:
                            a[rng.randrange(1, len(a))] ^= 1 << rng.randrange(8)
                        elif how == "append":
                            a.append(rng.randrange(256))
                        elif how == "cut" and len(a) > 1:
                            a.pop()
                        elif how == "prefix":
                            a[0] = rng.choice([0x4f, 0x51, 0x00])
                        if how == "remove":
                            st.pop()
                        else:
                            st[-1] = bytes(a)
                        ops.append("annex_" + how)
                    else:
                        st = tx.wit.vtxinwit[rng.choice(real)].scriptWitness.stack
                        st.append(rand_annex())
                        ops.append("annex_add")
                elif op == "amount":
                    o = tx.vout[rng.randrange(len(tx.vout))]
                    o.nValue = max(0, o.nValue - rng.randint(1, 1000)) if rng.random() < 0.6 else o.nValue + rng.randint(1, 50_000)
                    ops.append(op)
                elif op == "sequence":
                    i = rng.randrange(n)
                    tx.vin[i].nSequence = rng.choice([x for x in SEQS + [0x80000000 | rng.randrange(2 ** 31)] if x != tx.vin[i].nSequence])
                    ops.append(op)
                elif op == "locktime":
                    tx.nLockTime = rng.choice([x for x in (0, rng.randint(1, 100)) if x != tx.nLockTime] or [1])
                    ops.append(op)
                elif op == "version":
                    tx.version = rng.choice([x for x in VERSIONS if x != tx.version])
                    ops.append(op)
                elif op == "outspk":
                    tx.vout[rng.randrange(len(tx.vout))].scriptPubKey = rng.choice([bytes(OUT_SPK), TRUE_SPK, b"\x00\x14" + rng.randbytes(20)])
                    ops.append(op)
                elif op == "qop_ht04":
                    # 0x04 on an OP_CHECKSIGQOP signature (invalid there): extend an honest signature with the hash type byte
                    done = False
                    for i in rng.sample(real, len(real)):
                        if slots[i].kind != "TS":
                            continue
                        st = tx.wit.vtxinwit[i].scriptWitness.stack
                        cand = [j for j, x in enumerate(st) if len(x) in (266, 267)]
                        if cand:
                            j = rng.choice(cand); st[j] = st[j][:266] + b"\x04"; done = True
                            break
                    ops.append("qop_ht04" if done else "qop_ht04_none")
            return "+".join(ops) or "none"

        # ---- the three verdicts ----
        def heights_of(coins):
            return [self.hmap[(c[0].hash, c[0].n)] for c in coins]

        def rust_valid(tx, spent_ref, hts):
            spent = json.dumps([{"amount": a, "script_pubkey": s.hex(), "height": h} for (a, s), h in zip(spent_ref, hts)])
            out = subprocess.run([rust_bin, "--case", tx.serialize().hex(), spent, str(node.getblockcount() + 1)], capture_output=True, text=True, timeout=120)
            return json.loads(out.stdout.strip().splitlines()[-1])["valid"]

        agree = disagree = valid_n = unsupported = 0
        warm_probe = [0, 0]
        honest_n = honest_rej = honest_unexp = 0
        by_kind, by_mut = {}, {}
        bad, exp_bad = [], []
        t0 = time.time()
        for case in range(n_cases):
            if cur[0] < 0 or node.getblockcount() > 144 * (DAY0 + cur[0]) + 8 or all((a, cur[0]) in day_used for a in range(KD)):
                open_window()
            tx, coins, slots, tags, expect = build(case)
            mutated = rng.random() < 0.7
            honest_hex = tx.serialize().hex()
            honest_spent = [c[1] for c in coins]
            op = mutate(tx, coins, slots) if mutated else "none"
            if mutated and warm_rng.random() < 0.5:
                # consensus check of the honest transaction in a block that is built but not submitted (TestBlockValidity
                # stores to the cache); relay policy would refuse most generated cases before any script ran
                try:
                    self.generateblock(node, "raw(51)", [honest_hex], submit=False, sync_fun=self.no_op)
                    tags = tags | {"warm"}
                except JSONRPCException:
                    tags = tags | {"warm-invalid"}
                if "warm" in tags:
                    # probe: the warmed transaction with one byte of one QOP input's first witness item flipped, judged
                    # by all three (the node again in an unsubmitted block, so nothing is spent)
                    ft = tx_from_hex(honest_hex)
                    qin = [i for i, o in enumerate(honest_spent) if bytes(o.scriptPubKey)[:2] == b"\x53\x20"
                           and len(ft.wit.vtxinwit[i].scriptWitness.stack) >= 2 and len(ft.wit.vtxinwit[i].scriptWitness.stack[0]) > 0]
                    if qin:
                        fi = warm_rng.choice(qin); st = ft.wit.vtxinwit[fi].scriptWitness.stack
                        b0 = bytearray(st[0]); b0[warm_rng.randrange(len(b0))] ^= 1 << warm_rng.randrange(8); st[0] = bytes(b0)
                        sp_f = [(o.nValue, bytes(o.scriptPubKey)) for o in honest_spent]
                        hts_f = heights_of(coins)
                        res_f = qop_ref.validate_tx(qop_ref.parse_tx(ft.serialize()), sp_f, heights=hts_f, b0=0, block_height=node.getblockcount() + 1)
                        ref_f = res_f["valid"] and v1_ok(ft, honest_spent)
                        rust_f = ref_f
                        if rust_bin:
                            try:
                                rust_f = rust_valid(ft, sp_f, hts_f) and v1_ok(ft, honest_spent)
                            except Exception:
                                rust_f = None
                        try:
                            self.generateblock(node, "raw(51)", [ft.serialize().hex()], submit=False, sync_fun=self.no_op)
                            node_f = True
                        except JSONRPCException:
                            node_f = False
                        warm_probe[0] += 1; warm_probe[1] += node_f
                        if node_f == ref_f == rust_f:
                            agree += 1
                        else:
                            disagree += 1
                            bad.append({"case": case, "tags": sorted(tags), "mutation": "warm_probe", "node": node_f, "ref": ref_f,
                                        "rust": rust_f, "ref_inputs": res_f["inputs"], "ref_tx_rule": res_f["tx_rule"],
                                        "expected": None, "tx": ft.serialize().hex(),
                                        "spent": [{"amount": a, "script_pubkey": x.hex()} for a, x in sp_f]})
            if mutated:
                expect = None
            spent = [c[1] for c in coins]
            spent_ref = [(o.nValue, bytes(o.scriptPubKey)) for o in spent]
            txhex = tx.serialize().hex()
            hts = heights_of(coins)
            res = qop_ref.validate_tx(qop_ref.parse_tx(tx.serialize()), spent_ref, heights=hts, b0=0, block_height=node.getblockcount() + 1)
            if any("unsupported" in r for r in res["inputs"]):
                unsupported += 1
                continue
            v1 = v1_ok(tx, spent)
            ref_ok = res["valid"] and v1
            rust_ok = ref_ok
            if rust_bin:
                try:
                    rust_ok = rust_valid(tx, spent_ref, hts) and v1
                except Exception:
                    rust_ok = None
            try:
                self.generateblock(node, "raw(51)", [txhex])
                node_ok = True
            except Exception:
                node_ok = False
            valid_n += node_ok
            if os.environ.get("QOP_FUZZ_WARM_DEBUG") and ({"warm", "warm-invalid"} & tags):
                self.log.info(f"warm-debug case {case} {sorted(tags & {'warm', 'warm-invalid'})} op {op} node {node_ok} ref {ref_ok} expect {expect}")
            for t in sorted(tags | {"ALL", "mutated" if mutated else "honest"}):
                by_kind.setdefault(t, [0, 0]); by_kind[t][0] += 1; by_kind[t][1] += node_ok
            for o in op.split("+"):
                by_mut.setdefault(o, [0, 0]); by_mut[o][0] += 1; by_mut[o][1] += node_ok
            rec = {"case": case, "tags": sorted(tags), "mutation": op, "node": node_ok, "ref": ref_ok, "rust": rust_ok,
                   "ref_inputs": res["inputs"], "ref_tx_rule": res["tx_rule"], "v1_ok": v1, "expected": expect, "tx": txhex,
                   "spent": [{"amount": a, "script_pubkey": s.hex()} for a, s in spent_ref]}
            if node_ok == ref_ok == rust_ok:
                agree += 1
            else:
                disagree += 1; bad.append(rec)
            if not mutated:
                honest_n += 1
                if expect and not node_ok:
                    honest_rej += 1; exp_bad.append(rec)
                elif not expect and node_ok:
                    honest_unexp += 1; exp_bad.append(rec)
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fuzz_disagreements.json")
        with open(path, "w") as f:
            json.dump({"seed": seed, "n": n_cases, "disagreements": bad, "expectation_mismatches": exp_bad}, f, indent=1)
        dt = time.time() - t0
        self.log.info(f"cases {n_cases}: agree {agree}, disagree {disagree}, unsupported {unsupported}; valid by the node {valid_n}; {dt:.1f} s")
        self.log.info(f"honest {honest_n}: rejected by the node although expected valid {honest_rej}, accepted although expected invalid {honest_unexp}")
        self.log.info(f"warm probes (one witness byte flipped after the honest transaction was checked): {warm_probe[0]}, valid by the node {warm_probe[1]}")
        self.log.info("by kind (cases, valid): " + ", ".join(f"{k} {v[0]}/{v[1]}" for k, v in sorted(by_kind.items())))
        self.log.info("by mutation (cases, valid): " + ", ".join(f"{k} {v[0]}/{v[1]}" for k, v in sorted(by_mut.items())))
        for b in bad[:10]:
            self.log.info(f"DISAGREE case {b['case']} {b['tags']} mutation {b['mutation']}: node {b['node']} ref {b['ref']} rust {b['rust']} {b['ref_inputs']} tx {b['tx'][:200]}")
        self.log.info(f"dated signing: {len(day_used)} day keys used in {cur[0] + 1} windows, signer violations {len(qop_sign.VIOLATIONS)}")
        assert_equal(qop_sign.VIOLATIONS, [])
        assert_equal(disagree, 0)
        assert_equal(honest_rej + honest_unexp, 0)


if __name__ == "__main__":
    QOPFuzz(__file__).main()
