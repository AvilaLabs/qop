"""Test cases for qop_ref using the honest signer.

Writes vectors.json (part 1 only: no case uses OP_CHECKSIGQOP; each is evaluated with scripts=False and asserted identical
with scripts=True) and vectors_scripts.json (part 2: cases using OP_CHECKSIGQOP, evaluated with scripts=True)."""
import copy
import hashlib
import json
import os

from qop_ref import (Tx, TxIn, TxOut, parse_tx, serialize_tx, validate_tx, message_for,
                      split_annex, script_ops, Fail, is_v, leaf_hash, branch_hash, N, sha256, bip341_sighash)
from qop_sign import Address, ScriptKey, SparseScriptKey, bip340_sign, bip340_xonly, e_pubkey, sign_e, sign_w, w_material

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "..", "vectors")

ADDR_A = Address(0x1111, b"seed-A")
ADDR_B = Address(0x2222, b"seed-B")
ADDR_T1 = Address(0x3333, b"seed-T1", 1)
ADDR_T3 = Address(0x4444, b"seed-T3", 3)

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


def record(target, name, raw, spent, res):
    target.append({"name": name, "tx": raw.hex(),
                   "spent_outputs": [{"amount": a, "script_pubkey": s.hex()} for a, s in spent],
                   "expected": res})


def check(name, tx, spent, valid, inputs, tx_rule="ok", reason=None, scripts_expect=None):
    """Round-trip the tx through serialization, validate, compare to expectation.

    A case without OP_CHECKSIGQOP goes to vectors.json, evaluated with part 2 off and asserted identical with it on.
    A case using it goes to vectors_scripts.json (part 2 on). scripts_expect=(valid, inputs, tx_rule, reason) marks a
    part-1 case that 0xbb turns around: the expectation above is for part 1 only (OP_SUCCESS), scripts_expect for
    part 2, and the same tx is recorded in both files."""
    raw = serialize_tx(tx)
    ptx = parse_tx(raw)
    if scripts_expect is not None:
        res = validate_tx(ptx, spent, scripts=False)
        res2 = validate_tx(ptx, spent, scripts=True)
        ok = matches(res, valid, inputs, tx_rule, reason) and matches(res2, *scripts_expect)
        record(vectors, name, raw, spent, res)
        record(vectors_scripts, name + " (OP_CHECKSIGQOP active)", raw, spent, res2)
        results.append((name, ok, (res, res2)))
        shown = (res, res2)
    elif uses_qop_op(ptx, spent):
        res = validate_tx(ptx, spent, scripts=True)
        ok = matches(res, valid, inputs, tx_rule, reason)
        record(vectors_scripts, name, raw, spent, res)
        results.append((name, ok, res))
        shown = res
    else:
        res = validate_tx(ptx, spent, scripts=False)
        ok = matches(res, valid, inputs, tx_rule, reason) and res == validate_tx(ptx, spent, scripts=True)
        record(vectors, name, raw, spent, res)
        results.append((name, ok, res))
        shown = res
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -> %r" % (shown,)))
    return tx


def single(addr, kind, ht=0x00, j=0, nth_valid=0, annex=None, amount=50000):
    """One-input tx spending addr through leaf kind ('E' or 'W')."""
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
        check("W single spend hash type %s" % nm, tx, sp, True, ["ok"])
    for addr, jj, nm in ((ADDR_T1, 0, "h=1 j=0"), (ADDR_T1, 1, "h=1 j=1"),
                         (ADDR_T3, 5, "h=3 j=5"), (ADDR_T3, 0, "h=3 j=0"), (ADDR_T3, 7, "h=3 j=7")):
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
    check("W wrong sibling", wit_edit(tx, 1, lambda c: flip(c, 5)), sp, False, ["fail"], "ok")
    # An extra sibling changes ps (spec 3.2 seeds from every sibling), so the digits fail before the commitment.
    check("W control block too long", wit_edit(tx, 1, lambda c: c + b"\x00" * 32), sp,
          False, ["fail"], "ok", "digit sum")
    check("W control block wrong length (+1 byte)", wit_edit(tx, 1, lambda c: c + b"\x00"), sp,
          False, ["fail"], "ok", "length")
    check("W control block too short (empty path)", wit_edit(tx, 1, lambda c: c[:1]), sp,
          False, ["fail"], "ok", "m = 0")
    check("W control byte low bit clear", wit_edit(tx, 1, lambda c: flip(c, 0)), sp,
          False, ["fail"], "ok", "low bit")
    check("W 65-byte signature with hash type 0x00", wit_edit(tx, 0, lambda s: s + b"\x00"), sp,
          False, ["fail"], "ok", "0x00")
    check("W single stack with extra item", mutated(tx, lambda t: t.witnesses[0].insert(1, b"\x01" * 33)),
          sp, False, ["fail"], "ok")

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
    check("W tree path missing (single form on tree address)", mutated(ttx, lambda t: t.witnesses[0].pop(1)),
          tsp, False, ["fail"], "ok", "digit sum")   # single form uses ps = pt, not ps_j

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
    scr_mix = push(bip340_xonly(sk_s)) + b"\xad" + push(ks.pubkey) + CSW
    tx, sp = script_spend(scr_mix, lambda m: [ks.sign(m)[0], b"", bip340_sign(sk_s, m)])
    check("script Schnorr CHECKSIGVERIFY then OP_CHECKSIGQOP", tx, sp, True, ["ok"])

    tx, sp = script_spend(scr1, lambda m: list(ks_other.sign(m)))
    check("script OP_CHECKSIGQOP wrong key", tx, sp, False, ["fail"], "ok", "key mismatch")
    tx, sp = script_spend(scr1, lambda m: [ks.sign(m, 0x04)[0], b""])
    check("script OP_CHECKSIGQOP hash type 0x04", tx, sp, False, ["fail"], "ok", "0x04")
    tx, sp = script_spend(push(ks.pubkey[:47]) + CSW, lambda m: list(ks.sign(m)))
    check("script OP_CHECKSIGQOP 47-byte pubkey", tx, sp, False, ["fail"], "ok", "48 bytes")
    twice = (b"\x6e" + push(ks.pubkey) + CSW + b"\x69") * 2 + push(ks.pubkey) + CSW
    tx, sp = script_spend(twice, lambda m: list(ks.sign(m)))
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
    e_leaf_d = leaf_hash(0xE2, e_pubkey(sk_d))
    def deep_e(depth):
        sibs = [sha256(b"deep sibling" + bytes([depth]) + i.to_bytes(2, "big")) for i in range(depth)]
        k = e_leaf_d
        for sb in sibs:
            k = branch_hash(k, sb)
        c = bytes([0xE3]) + b"".join(sibs)
        tx = new_tx(1); sp = [(70000, b"\x53\x20" + k)]
        tx.witnesses[0] = [sign_e(sk_d, c, m_of(tx, sp, 0, 0)), c]
        return tx, sp
    tx, sp = deep_e(128)
    check("E leaf at depth 128", tx, sp, True, ["ok"])
    tx, sp = deep_e(129)
    check("E leaf at depth 129 with a matching commitment", tx, sp, False, ["fail"], "ok", "control block bad length")
    c0 = b"\xE5"
    k0 = w_material(b"depth-zero-W", c0)["K"]
    tx = new_tx(1); sp = [(70000, b"\x53\x20" + leaf_hash(0xE4, k0))]
    tx.witnesses[0] = [sign_w(b"depth-zero-W", c0, m_of(tx, sp, 0, 0), 0x00, None, 0), c0]
    check("W leaf at depth 0 with a matching commitment", tx, sp, False, ["fail"], "ok", "m = 0")

    tx, sp = single(ADDR_A, "E", 0x01)
    check("E 66-byte signature, hash type byte doubled", wit_edit(tx, 0, lambda s: s + s[-1:]), sp, False, ["fail"], "ok")
    tx, sp = single(ADDR_A, "W", 0x01)
    check("W 268-byte signature, hash type byte doubled", wit_edit(tx, 0, lambda s: s + s[-1:]), sp, False, ["fail"], "ok")
    check("W single form with two extra items", mutated(tx, lambda t: t.witnesses[0].__setitem__(slice(1, 1), [b"\x01", b"\x01"])), sp, False, ["fail"], "ok")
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

    tx, sp = script_spend(scr1, lambda m: [ks.sign(b"\x00" * 32, 0x04)[0], b""])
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
    pair = b"\x6b\x6e" + push(ks.pubkey) + CSW + b"\x69" + push(ks.pubkey) + CSW     # pad to the alt stack, check twice
    def pair_items(target):
        def f(m):
            sig = ks.sign(m)[0]
            base = 1 + ser_len(b"") + ser_len(sig) + ser_len(b"") + ser_len(pair) + ser_len(bytes(33)) + 50
            return [sig, b"", bytes(target - base)]
        return f
    tx, sp = script_spend(pair, pair_items(630))
    check("script two OP_CHECKSIGQOP checks with the budget used exactly (630)", tx, sp, True, ["ok"])
    tx, sp = script_spend(pair, pair_items(629))
    check("script two OP_CHECKSIGQOP checks with the budget one short (629)", tx, sp, False, ["fail"], "ok", "budget")
    # the path charge (bip/qop-scripts.md section 1): an h = 24 key checked three times costs
    # 3 x (315 + 388 // 4) = 1236; a flat 315 would have allowed it at 945, so 1235 separates the two rules
    pair_t = (b"\x6b\x6e" + push(ksp.pubkey) + CSW + b"\x69\x6e" + push(ksp.pubkey) + CSW + b"\x69"
              + push(ksp.pubkey) + CSW)
    def pair_t_items(target):
        def f(m):
            sig, path = ksp.sign(m)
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

    total = len(results)
    passed = sum(1 for _, ok, _ in results if ok)
    print("TOTAL %d/%d passed (vectors.json %d, vectors_scripts.json %d)" % (passed, total, len(vectors),
                                                                              len(vectors_scripts)))
    with open(os.path.join(VEC, "vectors.json"), "w") as f:
        json.dump(vectors, f, indent=1)
    with open(os.path.join(VEC, "vectors_scripts.json"), "w") as f:
        json.dump(vectors_scripts, f, indent=1)
    return passed == total


if __name__ == "__main__":
    raise SystemExit(0 if run() else 1)
