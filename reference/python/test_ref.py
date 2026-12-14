"""Test cases for qop_ref using the honest signer.

Writes vectors.json (part 1 only: no case uses OP_CHECKSIGQOP; each is evaluated with scripts=False and asserted identical
with scripts=True) and vectors_scripts.json (part 2: cases using OP_CHECKSIGQOP, evaluated with scripts=True)."""
import copy
import hashlib
import json
import os

from qop_ref import (Tx, TxIn, TxOut, parse_tx, serialize_tx, validate_tx, message_for,
                      split_annex, script_ops, Fail, is_v, leaf_hash, branch_hash, N, sha256, bip341_sighash)
from qop_ref import sib_hash, be32
from qop_sign import (Address, ScriptKey, SparseScriptKey, bip340_sign, bip340_xonly, e_leaf_for, e_pubkey, sign_e,
                      sign_w, w_material, tree_path, tree_content)

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "..", "vectors")

ADDR_A = Address(0x1111, b"seed-A")
ADDR_B = Address(0x2222, b"seed-B")
ADDR_T1 = Address(0x3333, b"seed-T1", 1)
ADDR_T2 = Address(0x3434, b"seed-T2", 2)
ADDR_T3 = Address(0x4444, b"seed-T3", 3)
FAR = 10 ** 7             # height of a spending block that no horizon in these vectors reaches
B0 = 1000                 # activation height of these vectors; day t has horizon B0 + 144 t (spec section 5)

results = []   # (name, ok, detail)
vectors = []          # part 1 only
vectors_scripts = []  # part 2 (OP_CHECKSIGQOP)


def new_tx(n_in, n_out=2):
    ins = [TxIn(sha256(bytes([i])), i, b"", 0xFFFFFFFD) for i in range(n_in)]
    outs = [TxOut(1000 + 7 * k, b"\x00\x14" + bytes([k]) * 20) for k in range(n_out)]
    return Tx(2, ins, outs, [[] for _ in range(n_in)], 500000)


def m_of(tx, spent, idx, ht, annex=None):
    return message_for(tx, spent, idx, ht, annex)


def set_annex_placeholder(tx, idx, annex):
    tx.witnesses[idx] = [b"\x00", annex]


def uses_qop_op(tx, spent):
    """True when a v3 input's 0xc0 leaf script has opcode 0xbb (scanned in order, as the OP_SUCCESS pre-scan does)."""
    for idx in range(len(tx.inputs)):
        if not is_v(spent[idx][1], 0x53):
            continue
        stack, _ = split_annex(list(tx.witnesses[idx]))
        if len(stack) < 3 or not stack[-1] or stack[-1][0] & 0xFE != 0xC0:
            continue
        try:
            for op, _ in script_ops(stack[-2]):
                if op == 0xBB:
                    return True
        except Fail:
            pass
    return False


def matches(res, valid, inputs, tx_rule, reason):
    ok = res["valid"] == valid and len(res["inputs"]) == len(inputs)
    for got, want in zip(res["inputs"], inputs):
        if not got.startswith(want):
            ok = False
    if not res["tx_rule"].startswith(tx_rule):
        ok = False
    if reason is not None and reason not in " ".join(res["inputs"] + [res["tx_rule"]]):
        ok = False
    return ok


def record(target, name, raw, spent, res, heights, block_height):
    target.append({"name": name, "tx": raw.hex(), "block_height": block_height,
                   "spent_outputs": [{"amount": a, "script_pubkey": s.hex(), "height": hh} for (a, s), hh in zip(spent, heights)],
                   "expected": res})


def check(name, tx, spent, valid, inputs, tx_rule="ok", reason=None, scripts_expect=None, heights=None, block_height=None):
    """Round-trip the tx through serialization, validate, compare to expectation.

    A case without OP_CHECKSIGQOP goes to vectors.json, evaluated with part 2 off and asserted identical with it on.
    A case using it goes to vectors_scripts.json (part 2 on). scripts_expect=(valid, inputs, tx_rule, reason) marks a
    part-1 case that 0xbb turns around: the expectation above is for part 1 only (OP_SUCCESS), scripts_expect for
    part 2, and the same tx is recorded in both files."""
    raw = serialize_tx(tx)
    ptx = parse_tx(raw)
    heights = heights or [1] * len(spent)          # creation height of each spent coin; old coins unless a case says otherwise
    if block_height is None:
        block_height = FAR                         # height of the spending block; far above every horizon unless a case says otherwise
    if scripts_expect is not None:
        res = validate_tx(ptx, spent, scripts=False, heights=heights, b0=B0, block_height=block_height)
        res2 = validate_tx(ptx, spent, scripts=True, heights=heights, b0=B0, block_height=block_height)
        ok = matches(res, valid, inputs, tx_rule, reason) and matches(res2, *scripts_expect)
        record(vectors, name, raw, spent, res, heights, block_height)
        record(vectors_scripts, name + " (OP_CHECKSIGQOP active)", raw, spent, res2, heights, block_height)
        results.append((name, ok, (res, res2)))
        shown = (res, res2)
    elif uses_qop_op(ptx, spent):
        res = validate_tx(ptx, spent, scripts=True, heights=heights, b0=B0, block_height=block_height)
        ok = matches(res, valid, inputs, tx_rule, reason)
        record(vectors_scripts, name, raw, spent, res, heights, block_height)
        results.append((name, ok, res))
        shown = res
    else:
        res = validate_tx(ptx, spent, scripts=False, heights=heights, b0=B0, block_height=block_height)
        ok = matches(res, valid, inputs, tx_rule, reason) and res == validate_tx(ptx, spent, scripts=True, heights=heights, b0=B0, block_height=block_height)
        record(vectors, name, raw, spent, res, heights, block_height)
        results.append((name, ok, res))
        shown = res
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -> %r" % (shown,)))
    return tx


_W_CLONES = {}


def fresh_w(addr, *key):
    """A W key signs one message once: each distinct (address, request) gets its own copy of the address, with new seeds. The same
    request returns the same copy, so a rebuilt transaction carries the identical signature."""
    k = (id(addr),) + key
    if k not in _W_CLONES:
        _W_CLONES[k] = Address(addr.sk, addr.seed + b"|clone%d" % len(_W_CLONES), addr.h, addr.cert)
    return _W_CLONES[k]


def single(addr, kind, ht=0x00, j=0, nth_valid=0, annex=None, amount=50000):
    """One-input tx spending addr through leaf kind ('E' or 'W'). A W spend uses a fresh copy of addr (see fresh_w)."""
    if kind == "W":
        addr = fresh_w(addr, ht, j, nth_valid, annex, amount)
    tx = new_tx(1)
    spent = [(amount, addr.spk)]
    if annex is not None:
        set_annex_placeholder(tx, 0, annex)
    m = m_of(tx, spent, 0, ht, annex)
    wit = addr.e_witness(m, ht) if kind == "E" else addr.w_witness(m, ht, j, nth_valid)
    tx.witnesses[0] = wit + ([annex] if annex is not None else [])
    return tx, spent


def mutated(tx, fn):
    t = copy.deepcopy(tx)
    fn(t)
    return t


def flip(b, pos, mask=0x01):
    return b[:pos] + bytes([b[pos] ^ mask]) + b[pos + 1:]


def run():
    # ---- E spends
    for ht, nm in ((0x00, "default"), (0x01, "0x01"), (0x81, "0x81"), (0x02, "0x02"),
                   (0x03, "0x03"), (0x82, "0x82"), (0x83, "0x83")):
        tx, sp = single(ADDR_A, "E", ht)
        check("E spend hash type %s" % nm, tx, sp, True, ["ok"])
    tx, sp = single(ADDR_A, "E", 0x01, annex=b"\x50annexdata")
    check("E spend with annex", tx, sp, True, ["ok"])

    # ---- W spends
    for ht, nm in ((0x00, "default"), (0x01, "0x01"), (0x81, "0x81")):
        tx, sp = single(ADDR_A, "W", ht)
        check("W tree spend (h=1, position 0) hash type %s" % nm, tx, sp, True, ["ok"])
    for addr, jj, nm in ((ADDR_T1, 0, "h=1 j=0"), (ADDR_T3, 5, "h=3 j=5"), (ADDR_T3, 0, "h=3 j=0"),
                         (ADDR_T3, 6, "h=3 j=6, the last ordinary position")):
        tx, sp = single(addr, "W", 0x00, j=jj)
        check("W tree spend %s" % nm, tx, sp, True, ["ok"])
    tx, sp = single(ADDR_A, "W", 0x00, nth_valid=1)
    check("W non-minimal ctr accepted by consensus", tx, sp, True, ["ok"])

    # ---- other inputs and leaves
    tx = new_tx(2)
    sp = [(40000, b"\x00\x14" + b"\x07" * 20), (50000, ADDR_A.spk)]
    m = m_of(tx, sp, 1, 0)
    tx.witnesses[1] = ADDR_A.e_witness(m)
    check("non-v3 input skipped beside E", tx, sp, True, ["skipped (not v3)", "ok"])

    script = b"\x51"
    sib = b"\x42" * 32
    q = branch_hash(leaf_hash(0xC0, script), sib)
    tx = new_tx(1)
    sp = [(9000, b"\x53\x20" + q)]
    tx.witnesses[0] = [script, bytes([0xC1]) + sib]
    check("tapscript leaf commitment only", tx, sp, True, ["ok"])
    tx2 = mutated(tx, lambda t: t.witnesses[0].__setitem__(0, b"\x52"))
    check("tapscript wrong script", tx2, sp, False, ["fail"], reason="commitment")

    q = branch_hash(leaf_hash(0xC2, b"anything"), sib)
    sp = [(9000, b"\x53\x20" + q)]
    tx = new_tx(1)
    tx.witnesses[0] = [b"ignored", b"anything", bytes([0xC3]) + sib]
    check("unknown leaf version accepted", tx, sp, True, ["ok"])

    # ---- transaction-wide
    def build_tw(plan, annex_on=None):
        # a W lead signs one message once: give each W lead of this plan its own copy of the address (followers share it)
        key = repr([(x[0], id(x[1]), x[2] if len(x) > 2 else None) for x in plan])
        cl = {id(x[1]): fresh_w(x[1], "tw", annex_on, key) for x in plan if x[0] == "lead" and x[2] == "W"}
        plan = [(x[0], cl.get(id(x[1]), x[1])) + tuple(x[2:]) for x in plan]
        n = len(plan)
        tx = new_tx(n)
        sp = [(30000 + 1000 * i, p[1].spk) for i, p in enumerate(plan)]
        if annex_on is not None:
            # the annex must be in place before m is computed
            for i in range(n):
                tx.witnesses[i] = [b"\x00"]
            set_annex_placeholder(tx, annex_on, b"\x50ff")
        m = message_for(tx, sp, 0, 0x04, None)
        for i, p in enumerate(plan):
            if p[0] == "lead":
                w = p[1].e_witness(m, 0x04) if p[2] == "E" else p[1].w_witness(m, 0x04)
            else:
                w = [b"\x04"]
            tx.witnesses[i] = w + ([b"\x50ff"] if i == annex_on else [])
        return tx, sp

    plan = [("lead", ADDR_A, "W"), ("follow", ADDR_A), ("follow", ADDR_A)]
    tx, sp = build_tw(plan)
    check("tx-wide W lead plus two followers", tx, sp, True, ["ok", "follower", "follower"])
    base_w = (tx, sp)

    plan = [("lead", ADDR_A, "E"), ("follow", ADDR_A)]
    tx, sp = build_tw(plan)
    check("tx-wide E lead plus follower", tx, sp, True, ["ok", "follower"])
    base_e = (tx, sp)

    plan = [("lead", ADDR_T3, "W"), ("follow", ADDR_T3)]
    tx, sp = build_tw(plan)
    check("tx-wide W tree lead plus follower", tx, sp, True, ["ok", "follower"])

    plan = [("lead", ADDR_A, "W"), ("lead", ADDR_B, "E"), ("follow", ADDR_A), ("follow", ADDR_B)]
    tx, sp = build_tw(plan)
    check("tx-wide two programs interleaved", tx, sp, True, ["ok", "ok", "follower", "follower"])
    base_two = (tx, sp)

    plan = [("lead", ADDR_A, "E"), ("follow", ADDR_A)]
    tx, sp = build_tw(plan, annex_on=1)
    check("tx-wide follower carrying an annex", tx, sp, True, ["ok", "follower"])

    # ---- rejections: byte changes only
    tx, sp = single(ADDR_A, "W")
    def wit_edit(tx, idx, fn):
        return mutated(tx, lambda t: t.witnesses[0].__setitem__(idx, fn(t.witnesses[0][idx])))

    check("W flipped chain value", wit_edit(tx, 0, lambda s: flip(s, 10 + 16 * 5 + 3)), sp,
          False, ["fail"], "ok", "salt")
    check("W flipped rho", wit_edit(tx, 0, lambda s: flip(s, 2)), sp, False, ["fail"], "ok")
    check("W wrong ctr", wit_edit(tx, 0, lambda s: flip(s, 9, 0x10)), sp, False, ["fail"], "ok")
    check("W wrong sibling", wit_edit(tx, 2, lambda c: flip(c, 5)), sp, False, ["fail"], "ok")
    # An extra sibling changes ps (spec 3.2 seeds from every sibling), so the digits fail before the commitment.
    check("W control block too long", wit_edit(tx, 2, lambda c: c + b"\x00" * 32), sp,
          False, ["fail"], "ok", "digit sum")
    check("W control block wrong length (+1 byte)", wit_edit(tx, 2, lambda c: c + b"\x00"), sp,
          False, ["fail"], "ok", "length")
    check("W control block too short (empty path)", wit_edit(tx, 2, lambda c: c[:1]), sp,
          False, ["fail"], "ok", "m = 0")
    check("W control byte low bit clear", wit_edit(tx, 2, lambda c: flip(c, 0)), sp,
          False, ["fail"], "ok", "low bit")
    check("W 65-byte signature with hash type 0x00", wit_edit(tx, 0, lambda s: s + b"\x00"), sp,
          False, ["fail"], "ok", "0x00")
    check("W tree stack with extra item", mutated(tx, lambda t: t.witnesses[0].insert(1, b"\x01" * 33)),
          sp, False, ["fail"], "ok", "stack items")

    ttx, tsp = single(ADDR_T3, "W", j=5)
    # another index changes ps_j, so the digit sum fails before the commitment is reached
    check("W tree index changed to another position", wit_edit(ttx, 1, lambda p: p[:3] + b"\x04" + p[4:]),
          tsp, False, ["fail"], "ok", "digit sum")
    check("W tree flipped path node", wit_edit(ttx, 1, lambda p: flip(p, 4 + 16 + 3)), tsp, False,
          ["fail"], "ok", "commitment")
    check("W tree path length not 4+16h (+1 byte)", wit_edit(ttx, 1, lambda p: p + b"\x00"), tsp,
          False, ["fail"], "ok", "path length")
    check("W tree path length not 4+16h (-1 byte)", wit_edit(ttx, 1, lambda p: p[:-1]), tsp,
          False, ["fail"], "ok", "path length")
    check("W tree j equals 2^h", wit_edit(ttx, 1, lambda p: b"\x00\x00\x00\x08" + p[4:]), tsp,
          False, ["fail"], "ok", "2^h")
    check("W tree j far above 2^h", wit_edit(ttx, 1, lambda p: b"\xff\xff\xff\xff" + p[4:]), tsp,
          False, ["fail"], "ok", "2^h")
    check("W tree h=0 path (4 bytes only)", wit_edit(ttx, 1, lambda p: p[:4]), tsp, False,
          ["fail"], "ok", "path length")
    check("W tree h=25 path (too long)", wit_edit(ttx, 1, lambda p: p[:4] + b"\x11" * (16 * 25)), tsp,
          False, ["fail"], "ok", "height")
    check("W single form now fails (tree path missing)", mutated(ttx, lambda t: t.witnesses[0].pop(1)),
          tsp, False, ["fail"], "ok", "stack items")

    etx, esp = single(ADDR_A, "E")
    check("E wrong sibling", wit_edit(etx, 1, lambda c: flip(c, 7)), esp, False, ["fail"], "ok")
    check("E control block wrong length", wit_edit(etx, 1, lambda c: c[:-1]), esp, False, ["fail"], "ok")
    check("E control byte low bit clear", wit_edit(etx, 1, lambda c: flip(c, 0)), esp, False, ["fail"],
          "ok", "low bit")
    check("E 65-byte signature with hash type 0x00", wit_edit(etx, 0, lambda s: s + b"\x00"), esp,
          False, ["fail"], "ok", "0x00")
    check("E s equals n", wit_edit(etx, 0, lambda s: s[:32] + N.to_bytes(32, "big")), esp, False,
          ["fail"], "ok", "s >= n")
    check("E s all ones", wit_edit(etx, 0, lambda s: s[:32] + b"\xff" * 32), esp, False,
          ["fail"], "ok", "s >= n")
    check("E flipped s bit", wit_edit(etx, 0, lambda s: flip(s, 40)), esp, False, ["fail"], "ok")
    check("E undefined hash type 0x05", wit_edit(etx, 0, lambda s: s + b"\x05"), esp, False,
          ["fail"], "ok", "undefined hash type")
    check("E SIGHASH_SINGLE without output", mutated(etx, lambda t: (
        t.witnesses[0].__setitem__(0, t.witnesses[0][0] + b"\x03"),
        t.outputs.pop(), t.outputs.pop())), esp, False, ["fail"], "ok", "SIGHASH_SINGLE")
    check("E empty witness", mutated(etx, lambda t: t.witnesses.__setitem__(0, [])), esp, False,
          ["fail"], "ok")

    # follower rules
    tx, sp = base_e
    check("follower without a fact", mutated(tx, lambda t: t.witnesses.__setitem__(0, [b"\x04"])),
          sp, False, ["follower", "follower"], "fail", "without a fact")
    check("follower before its fact", mutated(tx, lambda t: t.witnesses.reverse()), sp, False,
          ["follower", "ok"], "fail", "not after")
    check("two facts for one program", mutated(tx, lambda t: t.witnesses.__setitem__(
        1, list(t.witnesses[0]))), sp, False, ["ok", "ok"], "fail", "more than one fact")
    tx, sp = base_w
    check("two W facts for one program", mutated(tx, lambda t: t.witnesses.__setitem__(
        2, list(t.witnesses[0]))), sp, False, ["ok", "follower", "ok"], "fail", "more than one fact")
    tx, sp = base_two
    # input 1 (program B lead) replaced by a follower: program B has no fact
    check("follower for a different program", mutated(tx, lambda t: t.witnesses.__setitem__(
        1, [b"\x04"])), sp, False, ["ok", "follower", "follower", "follower"], "fail", "without a fact")
    tx, sp = base_e
    check("tx-wide message binds the transaction (output changed)",
          mutated(tx, lambda t: setattr(t.outputs[0], "amount", t.outputs[0].amount + 1)), sp,
          False, ["fail", "follower"], "ok")
    tx, sp = base_two
    check("tx-wide lead after follower of other program is fine", tx, sp, True,
          ["ok", "ok", "follower", "follower"])

    # ---- OP_CHECKSIGQOP in version 3 tapscript (bip/qop-scripts.md section 1)
    def push(b):
        return bytes([len(b)]) + b

    def script_spend(script, items_fn, sib=b"\x77" * 32):
        lh = leaf_hash(0xC0, script)
        q = branch_hash(lh, sib)
        sp = [(60000, b"\x53\x20" + q)]
        tx = new_tx(1)
        m = bip341_sighash(tx, sp, 0, 0, None, lh)
        tx.witnesses[0] = items_fn(m) + [script, bytes([0xC1]) + sib]
        return tx, sp

    CSW = b"\xbb"
    ks = ScriptKey(b"script-seed-1", b"\x11" * 16)
    ks_other = ScriptKey(b"script-seed-2", b"\x11" * 16)
    kt = ScriptKey(b"script-seed-t", b"\x22" * 16, 4)
    scr1 = push(ks.pubkey) + CSW
    tx, sp = script_spend(scr1, lambda m: list(ks.sign(m)))
    check("script OP_CHECKSIGQOP single key", tx, sp, True, ["ok"])
    scr_t = push(kt.pubkey) + CSW
    tx, sp = script_spend(scr_t, lambda m: list(kt.sign(m, 0, 9)))
    check("script OP_CHECKSIGQOP tree key h=4 j=9", tx, sp, True, ["ok"])
    bad_t = (tx, sp)

    keys3 = [ScriptKey(b"ms-%d" % i, bytes([0x30 + i]) * 16) for i in range(3)]
    scr23 = (push(keys3[0].pubkey) + CSW + b"\x6b" + push(keys3[1].pubkey) + CSW + b"\x6b"
             + push(keys3[2].pubkey) + CSW + b"\x6c\x93\x6c\x93\x52\x9c")
    tx, sp = script_spend(scr23, lambda m: [b"", b""] + list(keys3[1].sign(m)) + list(keys3[0].sign(m)))
    check("script 2-of-3 keys 1 and 2 sign", tx, sp, True, ["ok"])
    tx, sp = script_spend(scr23, lambda m: [b""] * 6)
    check("script 2-of-3 all signatures empty", tx, sp, False, ["fail"], "ok", "single true item")

    sk_s = 0x5555
    kmx = ScriptKey(b"script-seed-mix", b"\x11" * 16)
    scr_mix = push(bip340_xonly(sk_s)) + b"\xad" + push(kmx.pubkey) + CSW
    tx, sp = script_spend(scr_mix, lambda m: [kmx.sign(m)[0], b"", bip340_sign(sk_s, m)])
    check("script Schnorr CHECKSIGVERIFY then OP_CHECKSIGQOP", tx, sp, True, ["ok"])

    tx, sp = script_spend(scr1, lambda m: list(ks_other.sign(m)))
    check("script OP_CHECKSIGQOP wrong key", tx, sp, False, ["fail"], "ok", "key mismatch")
    def kfresh(tag):
        """A script key that has signed nothing: a key signs one message once, so each case below that signs gets its own."""
        return ScriptKey(b"script-seed-" + tag, b"\x11" * 16)
    k04 = kfresh(b"04")
    tx, sp = script_spend(push(k04.pubkey) + CSW, lambda m: [k04.sign(m, 0x04)[0], b""])
    check("script OP_CHECKSIGQOP hash type 0x04", tx, sp, False, ["fail"], "ok", "0x04")
    k47 = kfresh(b"47")
    tx, sp = script_spend(push(k47.pubkey[:47]) + CSW, lambda m: list(k47.sign(m)))
    check("script OP_CHECKSIGQOP 47-byte pubkey", tx, sp, False, ["fail"], "ok", "48 bytes")
    ktw = kfresh(b"twice")
    twice = (b"\x6e" + push(ktw.pubkey) + CSW + b"\x69") * 2 + push(ktw.pubkey) + CSW
    tx, sp = script_spend(twice, lambda m: list(ktw.sign(m)))
    check("script one signature checked three times via OP_2DUP", tx, sp, False, ["fail"], "ok",
          "budget")
    tx, sp = bad_t
    check("script OP_CHECKSIGQOP tree key bad path node",
          mutated(tx, lambda t: t.witnesses[0].__setitem__(1, flip(t.witnesses[0][1], 4 + 16 * 2 + 1))),
          sp, False, ["fail"], "ok", "tree key mismatch")
    ksp = SparseScriptKey(b"sparse-seed", b"\x44" * 16, 24, 0xABCDEF,
                          [sha256(b"sibling" + bytes([i]))[:16] for i in range(24)])
    tx, sp = script_spend(push(ksp.pubkey) + CSW, lambda m: list(ksp.sign(m)))
    check("script OP_CHECKSIGQOP sparse tree h=24, 388-byte path", tx, sp, True, ["ok"])
    check("script OP_CHECKSIGQOP h=25 path (404 bytes) bad path length",
          mutated(tx, lambda t: t.witnesses[0].__setitem__(1, t.witnesses[0][1] + b"\x11" * 16)), sp,
          False, ["fail"], "ok", "path height")
    # The earlier case here, OP_1 OP_NOP1, expected failure only because this reference leaves OP_NOP1 out; under
    # BIP 342 that script is valid, so it was a reference limitation recorded as a consensus vector.
    tx, sp = script_spend(b"\x00", lambda m: [])
    check("script leaves false", tx, sp, False, ["fail"], "ok", "single true item")
    tx, sp = script_spend(b"\x51\x50\xb0", lambda m: [])
    check("script OP_SUCCESS pre-scan accepts", tx, sp, True, ["ok"])
    # Part 1 alone: 0xbb is OP_SUCCESS187 in a v3 0xc0 leaf, so the script succeeds whatever the stack holds; with part 2
    # it is OP_CHECKSIGQOP and the same garbage fails. Recorded in both files.
    tx, sp = script_spend(CSW, lambda m: [b"\x01", b"\x02" * 3])
    check("script 0xbb alone with garbage stack is OP_SUCCESS187 (part 1 only)", tx, sp, True, ["ok"], "ok", None,
          scripts_expect=(False, ["fail"], "ok", "three items"))
    tx, sp = script_spend(push(ks.pubkey) + CSW, lambda m: [b"\x5a" * 266 + b"\x00", b"\x99" * 3])
    check("script 0xbb after a 48-byte key with an invalid signature and path is OP_SUCCESS187 (part 1 only)", tx, sp,
          True, ["ok"], "ok", None, scripts_expect=(False, ["fail"], "ok", "hash type"))

    # ---- shapes from the mutation run: each has a genuine commitment or signature, so only
    # the rule under test can reject it
    sk_d = 0x6666
    kappa_d = b"\x07" * 16
    e_leaf_d = e_leaf_for(e_pubkey(sk_d), kappa_d)
    def deep_e(depth):
        sibs = [sha256(b"deep sibling" + bytes([depth]) + i.to_bytes(2, "big")) for i in range(depth)]
        k = e_leaf_d
        for sb in sibs:
            k = branch_hash(k, sb)
        c = bytes([0xE3]) + kappa_d + b"".join(sibs)             # tree form, 17 + 32 d bytes
        tx = new_tx(1); sp = [(70000, b"\x53\x20" + k)]
        sig = sign_e(sk_d, c, m_of(tx, sp, 0, 0)) if depth <= 127 else b"\x01" * 64
        tx.witnesses[0] = [sig, c]
        return tx, sp
    tx, sp = deep_e(127)
    check("E leaf at tree-form depth 127", tx, sp, True, ["ok"])
    tx, sp = deep_e(128)
    check("E leaf at tree-form depth 128 with a matching commitment", tx, sp, False, ["fail"], "ok", "control block bad length")
    tx, sp = deep_e(129)
    check("E leaf at depth 129 with a matching commitment", tx, sp, False, ["fail"], "ok", "control block bad length")
    c0 = b"\xE5"
    k0 = w_material(b"depth-zero-W", c0)["K"]
    tx = new_tx(1); sp = [(70000, b"\x53\x20" + leaf_hash(0xE4, k0))]
    tx.witnesses[0] = [sign_w(b"depth-zero-W", c0, m_of(tx, sp, 0, 0), 0x00, None, 0), c0]
    check("W leaf at depth 0 with a matching commitment (single form)", tx, sp, False, ["fail"], "ok", "stack items")
    tx.witnesses[0] = [b"\x00" * 266, be32(0) + b"\x00" * 16, c0]
    check("W tree form at depth 0", tx, sp, False, ["fail"], "ok", "m = 0")

    tx, sp = single(ADDR_A, "E", 0x01)
    check("E 66-byte signature, hash type byte doubled", wit_edit(tx, 0, lambda s: s + s[-1:]), sp, False, ["fail"], "ok")
    tx, sp = single(ADDR_A, "W", 0x01)
    check("W 268-byte signature, hash type byte doubled", wit_edit(tx, 0, lambda s: s + s[-1:]), sp, False, ["fail"], "ok")
    check("W tree form with two extra items", mutated(tx, lambda t: t.witnesses[0].__setitem__(slice(1, 1), [b"\x01", b"\x01"])), sp, False, ["fail"], "ok", "stack items")
    s0 = Address(0x5501, b"seed-single-w", 0)          # a single-key W address (the form is gone)
    tx, sp = single(s0, "W")
    check("W single form with a matching commitment", tx, sp, False, ["fail"], "ok", "stack items")
    tx, sp = single(s0, "W", 0x04)
    check("W single form with hash type 0x04", tx, sp, False, ["fail"], "ok", "stack items")
    check("E R_x with no curve point (x = 5)", wit_edit(etx, 0, lambda s: (5).to_bytes(32, "big") + s[32:]), esp, False, ["fail"], "ok")
    check("E R_x not below p (2^256 - 1)", wit_edit(etx, 0, lambda s: b"\xff" * 32 + s[32:]), esp, False, ["fail"], "ok")

    # s = k with R = kG gives sG = R, so the recovered key is the point at infinity; anyone can write this signature
    from qop_ref import G, pt_mul
    k_inf = 0x1234567
    R_inf = pt_mul(k_inf, G)
    if R_inf[1] % 2:
        k_inf = N - k_inf
        R_inf = pt_mul(k_inf, G)
    check("E signature whose recovered key is the point at infinity",
          wit_edit(etx, 0, lambda s: R_inf[0].to_bytes(32, "big") + k_inf.to_bytes(32, "big")), esp, False, ["fail"], "ok", "infinity")

    kz = kfresh(b"zero")
    tx, sp = script_spend(push(kz.pubkey) + CSW, lambda m: [kz.sign(b"\x00" * 32, 0x04)[0], b""])
    check("script OP_CHECKSIGQOP 0x04 on a signature over the all-zero message", tx, sp, False, ["fail"], "ok", "0x04")
    tx, sp = script_spend(scr1, lambda m: [ks.sign(m)[0]])
    check("script OP_CHECKSIGQOP with two stack items", tx, sp, False, ["fail"], "ok", "three items")
    tx, sp = script_spend(push(ks.pubkey[:47]) + CSW + b"\x91", lambda m: [b"", b""])
    check("script 47-byte pubkey, empty signature, then OP_NOT", tx, sp, False, ["fail"], "ok", "48 bytes")
    tx, sp = script_spend(push(ks.pubkey + b"\x00") + CSW + b"\x91", lambda m: [b"", b""])
    check("script 49-byte pubkey, empty signature, then OP_NOT", tx, sp, False, ["fail"], "ok", "48 bytes")
    tx, sp = script_spend(push(ks.pubkey) + CSW + b"\x00\x9c", lambda m: [b"", b""])
    check("script empty signature and empty path, then OP_0 OP_NUMEQUAL (a key that doesn't sign)", tx, sp, True, ["ok"])
    tx, sp = script_spend(push(ks.pubkey) + CSW + b"\x00\x9c", lambda m: [b"", b"\x00" * 20])
    check("script empty signature with a 20-byte path, then OP_0 OP_NUMEQUAL (padding a non-signer's slot)", tx, sp, False, ["fail"], "ok", "non-empty path")
    # OP_CHECKSIGQOP in a branch that doesn't run checks nothing, so its operands may be anything (BIP 342 execution rules)
    # OP_IF <K> OP_CHECKSIGQOP OP_ELSE OP_TOALTSTACK OP_TOALTSTACK OP_1 OP_ENDIF: the else branch parks sig and path
    dead = b"\x63" + push(ks.pubkey) + CSW + b"\x67\x6b\x6b\x51\x68"
    tx, sp = script_spend(dead, lambda m: [b"", b"\x00" * 20, b""])
    check("script OP_CHECKSIGQOP in an unexecuted OP_IF branch, empty sig beside a 20-byte path", tx, sp, True, ["ok"])
    tx, sp = script_spend(dead, lambda m: [b"", b"\x00" * 20, b"\x01"])
    check("script the same OP_CHECKSIGQOP when the branch runs", tx, sp, False, ["fail"], "ok", "non-empty path")

    # ---- mutation run 3 follow-up: the exact validation budget, and the annex scan of the
    # transaction-wide message (only v1 and v3 inputs with at least two items carry an annex)
    def ser_len(b):
        return (1 if len(b) < 253 else 3) + len(b)
    kpr = kfresh(b"pair")
    pair = b"\x6b\x6e" + push(kpr.pubkey) + CSW + b"\x69" + push(kpr.pubkey) + CSW     # pad to the alt stack, check twice
    def pair_items(target):
        def f(m):
            sig = kpr.sign(m)[0]
            base = 1 + ser_len(b"") + ser_len(sig) + ser_len(b"") + ser_len(pair) + ser_len(bytes(33)) + 50
            return [sig, b"", bytes(target - base)]
        return f
    tx, sp = script_spend(pair, pair_items(630))
    check("script two OP_CHECKSIGQOP checks with the budget used exactly (630)", tx, sp, True, ["ok"])
    tx, sp = script_spend(pair, pair_items(629))
    check("script two OP_CHECKSIGQOP checks with the budget one short (629)", tx, sp, False, ["fail"], "ok", "budget")
    # the path charge (bip/qop-scripts.md section 1): an h = 24 key checked three times costs
    # 3 x (315 + 388 // 4) = 1236; a flat 315 would have allowed it at 945, so 1235 separates the two rules
    ksp2 = SparseScriptKey(b"sparse-seed-2", b"\x44" * 16, 24, 0xABCDEF, [sha256(b"sibling" + bytes([i]))[:16] for i in range(24)])
    pair_t = (b"\x6b\x6e" + push(ksp2.pubkey) + CSW + b"\x69\x6e" + push(ksp2.pubkey) + CSW + b"\x69"
              + push(ksp2.pubkey) + CSW)
    def pair_t_items(target):
        def f(m):
            sig, path = ksp2.sign(m)
            base = 1 + ser_len(sig) + ser_len(path) + ser_len(b"") + ser_len(pair_t) + ser_len(bytes(33)) + 50
            pad = target - base if target - base < 253 else target - base - 2     # a pad of 253+ bytes has a 3-byte length
            assert ser_len(bytes(pad)) - 1 + base == target
            return [sig, path, bytes(pad)]
        return f
    tx, sp = script_spend(pair_t, pair_t_items(1236))
    check("script h=24 tree key checked three times with the budget used exactly (1236, path charged)", tx, sp, True, ["ok"])
    tx, sp = script_spend(pair_t, pair_t_items(1235))
    check("script h=24 tree key checked three times with the budget one short (1235)", tx, sp, False, ["fail"], "ok", "budget")

    tx = new_tx(2)
    sp = [(30000, ADDR_A.spk), (31000, b"\x52\x20" + sha256(b"native v2"))]
    tx.witnesses[1] = [b"\x01", b"\x50\x00\x00\x00\x00"]
    tx.witnesses[0] = ADDR_A.e_witness(message_for(tx, sp, 0, 0x04, None), 0x04)
    check("tx-wide E lead beside a native v2/32 input whose last item starts 0x50 (not an annex)", tx, sp, True,
          ["ok", "skipped"])
    for sk_v1 in range(0x7000, 0x7000 + 5000):
        tx = new_tx(2)
        sp = [(30000, ADDR_A.spk), (32000, b"\x51\x20" + bip340_xonly(sk_v1))]
        sig_v1 = bip340_sign(sk_v1, bip341_sighash(tx, sp, 1, 0, None, None))
        if sig_v1[0] == 0x50:
            break
    tx.witnesses[1] = [sig_v1]
    tx.witnesses[0] = ADDR_A.e_witness(message_for(tx, sp, 0, 0x04, None), 0x04)
    check("tx-wide E lead beside a v1 key-path signature starting 0x50 (one item: not an annex)", tx, sp, True,
          ["ok", "skipped"])

    # ---- review round: annex binding, locktime binding, hash type 0x04 in a 0xc0 leaf, W at depth 128, open facts
    # Every vector signs with fresh keys; no W key signs two messages.
    def lead_follower(addr, kind, tamper=None, extra=None):
        """Lead (input 0), follower (input 1) for addr, plus optional extra inputs (spent, witness). tamper(tx) runs
        after signing."""
        extra = extra or []
        tx = new_tx(2 + len(extra))
        sp = [(30000, addr.spk), (31000, addr.spk)] + [(32000 + 1000 * i, e[0]) for i, e in enumerate(extra)]
        for i, e in enumerate(extra):
            tx.witnesses[2 + i] = list(e[1])
        m = message_for(tx, sp, 0, 0x04, None)
        tx.witnesses[0] = addr.e_witness(m, 0x04) if kind == "E" else addr.w_witness(m, 0x04)
        tx.witnesses[1] = [b"\x04"]
        if tamper:
            tamper(tx)
        return tx, sp

    v1_spk = b"\x51\x20" + bip340_xonly(0x7777)
    v1_sig = b"\x99" * 64
    ADDR_AN1 = Address(0x5101, b"seed-annex-1")
    tx, sp = lead_follower(ADDR_AN1, "E", extra=[(v1_spk, [v1_sig])],
                           tamper=lambda t: t.witnesses[2].append(b"\x50late"))
    check("tx-wide E lead, annex added to a v1 input after signing", tx, sp, False, ["fail", "follower", "skipped"],
          "ok")
    ADDR_AN2 = Address(0x5102, b"seed-annex-2")
    tx, sp = lead_follower(ADDR_AN2, "W", extra=[(v1_spk, [v1_sig])],
                           tamper=lambda t: t.witnesses[2].append(b"\x50late"))
    check("tx-wide W lead, annex added to a v1 input after signing", tx, sp, False, ["fail", "follower", "skipped"],
          "ok")
    # a v3 input with a 0xc0 leaf (script OP_1) beside the pair
    c0_script = b"\x51"
    c0_sib = b"\x61" * 32
    c0_spk = b"\x53\x20" + branch_hash(leaf_hash(0xC0, c0_script), c0_sib)
    c0_wit = [c0_script, bytes([0xC1]) + c0_sib]
    ADDR_AN3 = Address(0x5103, b"seed-annex-3")
    tx, sp = lead_follower(ADDR_AN3, "E", extra=[(c0_spk, c0_wit)],
                           tamper=lambda t: t.witnesses[2].append(b"\x50late"))
    check("tx-wide E lead, annex added to a v3 tapscript input after signing", tx, sp, False,
          ["fail", "follower", "ok"], "ok")
    ADDR_AN4 = Address(0x5104, b"seed-annex-4")
    tx, sp = lead_follower(ADDR_AN4, "W", extra=[(c0_spk, c0_wit)],
                           tamper=lambda t: t.witnesses[2].append(b"\x50late"))
    check("tx-wide W lead, annex added to a v3 tapscript input after signing", tx, sp, False,
          ["fail", "follower", "ok"], "ok")
    # controls: the annex is on the tapscript input already when the lead signs
    ADDR_AN5 = Address(0x5105, b"seed-annex-5")
    tx = new_tx(3)
    sp = [(30000, ADDR_AN5.spk), (31000, ADDR_AN5.spk), (32000, c0_spk)]
    tx.witnesses[2] = c0_wit + [b"\x50early"]
    tx.witnesses[0] = ADDR_AN5.e_witness(message_for(tx, sp, 0, 0x04, None), 0x04)
    tx.witnesses[1] = [b"\x04"]
    check("tx-wide E lead, annex on a v3 tapscript input from the start", tx, sp, True, ["ok", "follower", "ok"])

    ADDR_LT1 = Address(0x5201, b"seed-locktime-1")
    ADDR_LT2 = Address(0x5202, b"seed-locktime-2")
    for addr, kind in ((ADDR_LT1, "E"), (ADDR_LT2, "W")):
        tx = new_tx(2)
        tx.locktime += 1                    # the tx the signer saw
        sp = [(30000, addr.spk), (31000, addr.spk)]
        m = message_for(tx, sp, 0, 0x04, None)
        tx.witnesses[0] = addr.e_witness(m, 0x04) if kind == "E" else addr.w_witness(m, 0x04)
        tx.witnesses[1] = [b"\x04"]
        tx.locktime -= 1                    # the tx that is broadcast
        check("tx-wide %s lead signed over a different nLockTime" % kind, tx, sp, False, ["fail", "follower"], "ok")

    sk_cs = 0x7778
    cs_script = push_cs = bytes([32]) + bip340_xonly(sk_cs) + b"\xac"
    cs_lh = leaf_hash(0xC0, cs_script)
    cs_sib = b"\x62" * 32
    cs_spk = b"\x53\x20" + branch_hash(cs_lh, cs_sib)
    tx = new_tx(1)
    sp = [(60000, cs_spk)]
    tx.witnesses[0] = [bip340_sign(sk_cs, message_for(tx, sp, 0, 0x04, None), 0x04), cs_script, bytes([0xC1]) + cs_sib]
    check("script OP_CHECKSIG with a BIP 340 key and hash type 0x04", tx, sp, False, ["fail"], "ok",
          "undefined hash type")

    # W lead at the deepest control block: 128 nodes, tree form of height 1. Every sibling is arbitrary; they seed the key.
    d_sibs = [sha256(b"depth-128 node" + i.to_bytes(2, "big")) for i in range(128)]
    d_c = bytes([0xE5]) + b"".join(d_sibs)
    d_k = sib_hash(leaf_hash(0xE4, tree_content(b"seed-depth-128", d_c, 1))[:16])
    for sb in d_sibs:
        d_k = branch_hash(d_k, sb)
    d_spk = b"\x53\x20" + d_k
    tx = new_tx(2)
    sp = [(30000, d_spk), (31000, d_spk)]
    tx.witnesses[0] = [sign_w(b"seed-depth-128", d_c, message_for(tx, sp, 0, 0x04, None), 0x04, 0), tree_path(b"seed-depth-128", d_c, 1, 0), d_c]
    tx.witnesses[1] = [b"\x04"]
    check("tx-wide W lead at control block depth 128 plus follower", tx, sp, True, ["ok", "follower"])

    # open facts: a success through an unknown leaf version (here 0x52) is a fact for followers, not for uniqueness
    u_sk = 0x5301
    u_kappa = b"\x08" * 16
    u_e = e_leaf_for(e_pubkey(u_sk), u_kappa)
    u_content = b"unknown-version leaf"
    u_x = leaf_hash(0x52, u_content)
    u_spk = b"\x53\x20" + branch_hash(u_e, u_x)
    u_c_e = bytes([0xE3]) + u_kappa + u_x                # E in tree form beside the unknown leaf
    u_wit = [b"anything", u_content, bytes([0x53]) + u_e]

    def open_tx(plan):
        """plan: letters per input, 'U' unknown-version spend, 'E' E lead (hash type 0x04), 'F' follower."""
        tx = new_tx(len(plan))
        sp = [(30000 + 1000 * i, u_spk) for i in range(len(plan))]
        m = message_for(tx, sp, 0, 0x04, None)
        for i, ch in enumerate(plan):
            tx.witnesses[i] = {"U": list(u_wit), "F": [b"\x04"], "E": [sign_e(u_sk, u_c_e, m, 0x04), u_c_e]}[ch]
        return tx, sp

    check_ok = {"U": "ok", "E": "ok", "F": "follower"}
    for plan, valid, rule, reason, name in (
            ("UF", True, "ok", None, "follower after an unknown-version spend of its program"),
            ("FU", False, "fail", "not after", "follower before the unknown-version spend of its program"),
            ("UU", True, "ok", None, "two unknown-version spends of one program"),
            ("UUF", True, "ok", None, "two unknown-version spends of one program, then a follower"),
            ("UEF", True, "ok", None, "unknown-version spend, E 0x04 lead, follower for one program"),
            ("UFE", True, "ok", None, "unknown-version spend, follower, then the E 0x04 lead of one program"),
            ("EUF", True, "ok", None, "E 0x04 lead, unknown-version spend, follower for one program"),
            ("FUE", False, "fail", "not after", "follower before an unknown-version spend and an E 0x04 lead"),
            ("UEE", False, "fail", "more than one fact", "unknown-version spend and two E 0x04 leads")):
        tx, sp = open_tx(plan)
        check(name, tx, sp, valid, [check_ok[ch] for ch in plan], rule, reason)

    # ---- the gate (bip/qop.md section 3.1) and the sib step for W (section 2 step 5)
    # E tree form, d = 1, beside a 0xc0 leaf
    g_sk = 0x5401
    g_kappa = b"\x31" * 16
    g_e = e_leaf_for(e_pubkey(g_sk), g_kappa)
    t_hash = leaf_hash(0xC0, b"\x51")
    g_c = bytes([0xE3]) + g_kappa + t_hash
    tx = new_tx(1); sp = [(70000, b"\x53\x20" + branch_hash(g_e, t_hash))]
    tx.witnesses[0] = [sign_e(g_sk, g_c, m_of(tx, sp, 0, 0)), g_c]
    check("E tree form d=1 beside a tapscript leaf", tx, sp, True, ["ok"])
    sib_ok = (tx, sp)
    # honest P and sibling, wrong kappa: the signature is valid for the control block it names, which commits elsewhere
    bad_c = bytes([0xE3]) + b"\x32" * 16 + t_hash
    tx2 = mutated(tx, lambda t: t.witnesses.__setitem__(0, [sign_e(g_sk, bad_c, m_of(t, sp, 0, 0)), bad_c]))
    check("E tree form with the wrong gate", tx2, sp, False, ["fail"], "ok", "commitment")
    ADDR_G1 = Address(0x5402, b"seed-gate-1")
    tx, sp = single(ADDR_G1, "E")
    x16 = ADDR_G1.c_e[17:]
    bad_c = bytes([0xE3]) + b"\x33" * 16 + x16
    tx.witnesses[0] = [sign_e(ADDR_G1.sk, bad_c, m_of(tx, sp, 0, 0)), bad_c]
    check("E pair form with the wrong gate", tx, sp, False, ["fail"], "ok", "commitment")
    tx, sp = single(ADDR_G1, "E")
    check("E pair form (33-byte control block)", tx, sp, True, ["ok"])
    for nm, c_len in (("E control block of 1 + 64 bytes (the old two-node form)", 65), ("E control block of 16 bytes", 16),
                      ("E control block of 34 bytes", 34)):
        tx, sp = single(ADDR_G1, "E")
        c = (ADDR_G1.c_e + b"\x00" * 64)[:c_len]
        tx.witnesses[0] = [b"\x01" * 64, c]
        check(nm, tx, sp, False, ["fail"], "ok", "control block bad length")
    # d = 0: the leaf is the whole tree, control block of 17 bytes
    g0_c = bytes([0xE3]) + g_kappa
    tx = new_tx(1); sp = [(70000, b"\x53\x20" + g_e)]
    tx.witnesses[0] = [sign_e(g_sk, g0_c, m_of(tx, sp, 0, 0)), g0_c]
    check("E single-leaf tree, 17-byte control block", tx, sp, True, ["ok"])
    # W in a tree built without the sib step
    ADDR_G2 = Address(0x5403, b"seed-gate-2")
    old_q = branch_hash(ADDR_G2.e_leaf, ADDR_G2.w_leaf)
    tx = new_tx(1); sp = [(70000, b"\x53\x20" + old_q)]
    tx.witnesses[0] = ADDR_G2.w_witness(m_of(tx, sp, 0, 0))
    check("W spend of a tree built without the sib step", tx, sp, False, ["fail"], "ok", "commitment")

    # ---- dated form of W (spec 3.2.1, section 5): one wallet W tree (h = 2), certificate at position 3
    DK = ADDR_T2.dated()
    DAY0 = 3                                   # day t = e * 2^14 + i with e = 0
    used_days = iter(range(DAY0, DAY0 + 40))   # every signature takes a fresh day key

    def dated_tx(day, ht=0x00, n_in=1, tweak=None):
        """Input 0 spends ADDR_T2 through the dated form at (0, day); inputs 1.. spend ADDR_T2 as followers' coins' owners
        are set by the caller. Returns tx, spent, the signed message."""
        tx = new_tx(n_in)
        sp = [(60000 + k, ADDR_T2.spk) for k in range(n_in)]
        m = m_of(tx, sp, 0, ht)
        tx.witnesses[0] = ADDR_T2.dated_witness(m, 0, day, ht)
        if tweak:
            tweak(tx)
        return tx, sp

    def horizon(day):
        return B0 + 144 * day

    d = next(used_days)
    tx, sp = dated_tx(d)
    T = horizon(d)
    M = 100                                    # maturity: coins at T - 100 or below, spends at T or above
    check("dated spend", tx, sp, True, ["ok"], heights=[T - M - 1])
    check("dated spend, coin created at T - 100", tx, sp, True, ["ok"], heights=[T - M])
    check("dated spend, coin created at T - 99", tx, sp, False, ["ok"], "fail", "maturity", heights=[T - M + 1])
    check("dated spend, coin created at the horizon", tx, sp, False, ["ok"], "fail", "horizon", heights=[T])
    check("dated spend, coin created above the horizon", tx, sp, False, ["ok"], "fail", "horizon", heights=[T + 500])
    check("dated spend, coin created at height 0", tx, sp, True, ["ok"], heights=[0])
    check("dated spend, block at height T", tx, sp, True, ["ok"], heights=[T - M], block_height=T)
    check("dated spend, block at height T - 1", tx, sp, False, ["ok"], "fail", "early", heights=[T - M], block_height=T - 1)
    check("dated spend, block at height T + 1", tx, sp, True, ["ok"], heights=[T - M], block_height=T + 1)
    check("dated spend, block at height T - 1, coin too new as well", tx, sp, False, ["ok"], "fail", "early",
          heights=[T - M + 1], block_height=T - 1)
    check("dated spend, block at height T, coin created at T - 99", tx, sp, False, ["ok"], "fail", "maturity",
          heights=[T - M + 1], block_height=T)
    wit = tx.witnesses[0]
    check("dated spend, day index in dpath changed", mutated(tx, lambda t: t.witnesses.__setitem__(
        0, [wit[0], be32(d + 1) + wit[1][4:]] + wit[2:])), sp, False, ["fail"], "ok", heights=[1])
    check("dated spend, era index in epath changed", mutated(tx, lambda t: t.witnesses.__setitem__(
        0, wit[:3] + [be32(1) + wit[3][4:]] + wit[4:])), sp, False, ["fail"], "ok", heights=[1])
    check("dated spend, era and certificate signatures swapped", mutated(tx, lambda t: t.witnesses.__setitem__(
        0, wit[:2] + [wit[4], wit[3], wit[2], wit[5], wit[6]])), sp, False, ["fail"], "ok", heights=[1])
    for nm, ln in (("212", 212), ("244", 244)):
        check("dated spend, dpath of %s bytes" % nm, mutated(tx, lambda t: t.witnesses.__setitem__(
            0, [wit[0], (wit[1] + b"\x00" * 40)[:ln]] + wit[2:])), sp, False, ["fail"], "ok", heights=[1])
    check("dated spend, epath of 244 bytes", mutated(tx, lambda t: t.witnesses.__setitem__(
        0, wit[:3] + [wit[3] + b"\x00" * 16] + wit[4:])), sp, False, ["fail"], "ok", heights=[1])
    check("dated spend, dpath index 2^14", mutated(tx, lambda t: t.witnesses.__setitem__(
        0, [wit[0], be32(1 << 14) + wit[1][4:]] + wit[2:])), sp, False, ["fail"], "ok", heights=[1])
    check("dated spend, five stack items", mutated(tx, lambda t: t.witnesses.__setitem__(
        0, wit[:4] + [wit[5], wit[6]])), sp, False, ["fail"], "ok", heights=[1])
    check("dated spend, seven stack items", mutated(tx, lambda t: t.witnesses.__setitem__(
        0, wit[:5] + [wit[4], wit[5], wit[6]])), sp, False, ["fail"], "ok", heights=[1])
    check("dated spend, short certificate signature", mutated(tx, lambda t: t.witnesses.__setitem__(
        0, wit[:4] + [wit[4][:-1]] + wit[5:])), sp, False, ["fail"], "ok", heights=[1])
    check("dated spend, long era signature", mutated(tx, lambda t: t.witnesses.__setitem__(
        0, wit[:2] + [wit[2] + b"\x00"] + wit[3:])), sp, False, ["fail"], "ok", heights=[1])
    # the certificate key as an ordinary tree-form key: its certificate signature as the one signature
    check("certificate key presented as an ordinary key", mutated(tx, lambda t: t.witnesses.__setitem__(
        0, [wit[4], wit[5], wit[6]])), sp, False, ["fail"], "ok", heights=[1])
    # an ordinary position presented as the certificate position
    ord_path = tree_path(ADDR_T2.seed, ADDR_T2.c_w, ADDR_T2.h, 0, True)
    check("ordinary key presented as the certificate", mutated(tx, lambda t: t.witnesses.__setitem__(
        0, wit[:5] + [ord_path, wit[6]])), sp, False, ["fail"], "ok", heights=[1])
    # a dated path with the wrong tree path length (h = 1 path on an h = 2 tree)
    check("dated spend, certificate path one node short", mutated(tx, lambda t: t.witnesses.__setitem__(
        0, wit[:5] + [wit[5][:-16], wit[6]])), sp, False, ["fail"], "ok", heights=[1])
    # the same key, two forms: ordinary position 0 still spends the same address
    tx0, sp0 = single(ADDR_T2, "W", 0, 0)
    check("ordinary W spend at position 0 of a tree with a certificate", tx0, sp0, True, ["ok"], heights=[horizon(d) + 99])
    tx2, sp2 = single(ADDR_T2, "W", 0, 2)
    check("ordinary W spend at the last ordinary position", tx2, sp2, True, ["ok"])

    # dated 0x04 lead and a follower
    d = next(used_days)
    tx = new_tx(2)
    sp = [(60000, ADDR_T2.spk), (61000, ADDR_T2.spk)]
    tx.witnesses[0] = ADDR_T2.dated_witness(message_for(tx, sp, 0, 0x04, None), 0, d, 0x04)
    tx.witnesses[1] = [b"\x04"]
    T = horizon(d)
    check("dated 0x04 lead and follower", tx, sp, True, ["ok", "follower"], heights=[T - M - 1, T - M - 1])
    check("dated lead and follower, coins created at T - 100, block at height T", tx, sp, True, ["ok", "follower"],
          heights=[T - M, T - M], block_height=T)
    check("dated lead, follower coin created at T - 99", tx, sp, False, ["ok", "follower"], "fail", "maturity",
          heights=[T - M, T - M + 1])
    check("dated lead, follower coin created at the horizon", tx, sp, False, ["ok", "follower"], "fail", "horizon",
          heights=[T - M, T])
    check("dated lead, follower coin created above the horizon", tx, sp, False, ["ok", "follower"], "fail", "horizon",
          heights=[T - M, T + 7])
    check("dated lead, lead coin too new, follower old", tx, sp, False, ["ok", "follower"], "fail", "horizon",
          heights=[T, 1])
    check("dated lead and follower, block at height T - 1", tx, sp, False, ["ok", "follower"], "fail", "early",
          heights=[T - M, T - M], block_height=T - 1)
    # a follower of an ordinary lead is not held to any horizon
    tx = new_tx(2)
    tx.witnesses[0] = ADDR_T2.w_witness(message_for(tx, sp, 0, 0x04, None), 0x04, 1)
    tx.witnesses[1] = [b"\x04"]
    check("ordinary lead and follower with new coins", tx, sp, True, ["ok", "follower"], heights=[10 ** 6, 10 ** 6])
    # a dated input beside an ordinary one of the same address: the horizon holds for the dated input only
    d = next(used_days)
    tx = new_tx(2)
    sp = [(60000, ADDR_T2.spk), (61000, ADDR_A.spk)]
    tx.witnesses[0] = ADDR_T2.dated_witness(m_of(tx, sp, 0, 0x00), 0, d, 0x00)
    tx.witnesses[1] = ADDR_A.e_witness(m_of(tx, sp, 1, 0x00), 0x00)
    check("dated input beside an E input with a new coin", tx, sp, True, ["ok", "ok"], heights=[horizon(d) - M, 10 ** 6])
    # day in a later era is not built here; day 0 of era 0 has horizon B0
    d0 = 0
    tx = new_tx(1)
    sp = [(60000, ADDR_T2.spk)]
    tx.witnesses[0] = ADDR_T2.dated_witness(m_of(tx, sp, 0, 0x00), 0, d0, 0x00)
    check("dated spend on day 0, coin at B0 - 100", tx, sp, True, ["ok"], heights=[B0 - M], block_height=B0)
    check("dated spend on day 0, coin at B0 - 99", tx, sp, False, ["ok"], "fail", "maturity", heights=[B0 - M + 1], block_height=B0)
    check("dated spend on day 0, block at B0 - 1", tx, sp, False, ["ok"], "fail", "early", heights=[B0 - M], block_height=B0 - 1)

    from qop_sign import VIOLATIONS
    for v_ in VIOLATIONS:
        print("FAIL signer audit: " + v_)
    results.append(("signer audit: no key signs two different messages or counters", not VIOLATIONS, VIOLATIONS))
    total = len(results)
    passed = sum(1 for _, ok, _ in results if ok)
    print("TOTAL %d/%d passed (vectors.json %d, vectors_scripts.json %d)" % (passed, total, len(vectors),
                                                                              len(vectors_scripts)))
    with open(os.path.join(VEC, "vectors.json"), "w") as f:
        json.dump({"B0": B0, "vectors": vectors}, f, indent=1)
    with open(os.path.join(VEC, "vectors_scripts.json"), "w") as f:
        json.dump({"B0": B0, "vectors": vectors_scripts}, f, indent=1)
    return passed == total


if __name__ == "__main__":
    raise SystemExit(0 if run() else 1)
