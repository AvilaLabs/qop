#!/usr/bin/env python3
"""Spend each address in wallet_vectors.json through E and through W (at positions 0 and 2 on separate coins), the qoptr 2-of-2 example through its
tapscript leaf, and an h=2 script key (position 1) through a single-key tapscript leaf, with keys derived per
bip/qop-wallet.md, and check every spend with the consensus reference (qop_ref). Each key and position signs once."""
import hashlib, json, os
import wallet_vectors as w, test_ref as t, qop_ref as r, qop_sign as qs

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "..", "vectors")
ok = True


def accept(name, tx, spent):
    global ok
    res = r.validate_tx(r.parse_tx(r.serialize_tx(tx)), spent)
    print(name, res["valid"])
    ok &= res["valid"]


V = json.load(open(os.path.join(VEC, "wallet_vectors.json")))
import struct


def keys_of(v):
    path = [int(x[:-1]) for x in v["path"].split("/")[1:]]
    seed = bytes.fromhex(v["seed"])
    d = w.derive(seed, path + [0]); s = w.derive(seed, path + [1]).to_bytes(32, "big")
    hE = w.leaf(0xe2, w.ser33(w.pmul(d)) + w.gate_of(s)[1])
    return d, s, hE, qs.tagged_hash("QOP/seed", hE)[:16]


for v in V["addresses"]:
    d, s, hE, pt = keys_of(v)
    h = v["h"]; cW = bytes([0xe5]) + hE
    cE = bytes([0xe3]) + w.gate_of(s)[0] + w.leaf(0xe4, bytes.fromhex(v["W_content"]))[:16]
    assert cE.hex() == v["E_control_block"]
    q = bytes.fromhex(v["q"])
    mats = [w.w_mat(s, qs.tagged_hash("QOP/seed", hE + struct.pack(">I", j))[:16], h, j) for j in range(2 ** h - 1)]
    levels = w.tree_levels(pt, [m["K"] for m in mats] + [w.cert_key(s, hE, h)], True)
    assert qs.tagged_hash("QOP/tree", pt + bytes([h]) + levels[h][0]).hex() == v["W_content"]

    cE = bytes([0xe3]) + w.gate_of(s)[0] + w.leaf(0xe4, bytes.fromhex(v["W_content"]))[:16]
    assert cE.hex() == v["E_control_block"]
    q = bytes.fromhex(v["q"])
    # E signs one coin. Each W position signs exactly one message, on its own coin: tree addresses spend positions 0 and
    # 2 (position 1 is left unused); the last position is the certificate key and never signs a transaction.
    spent = [(50000, b"\x53\x20" + q)]
    tx = t.new_tx(1); m = t.m_of(tx, spent, 0, 0, None)
    tx.witnesses[0] = [qs.sign_e(d, cE, m), cE]
    accept("%s E" % v["path"], tx, spent)
    for n, j in enumerate((0, 2)):
        spent = [(50000 + 1000 * (n + 1), b"\x53\x20" + q)]          # a separate coin per position
        tx = t.new_tx(1); m = t.m_of(tx, spent, 0, 0, None)
        sig = qs.sign_with_mat(mats[j], m)
        tpath = struct.pack(">I", j) + b"".join(levels[l - 1][(j >> (l - 1)) ^ 1] for l in range(1, h + 1))
        tx.witnesses[0] = [sig, tpath, cW]
        accept("%s W h=%d position %d" % (v["path"], h, j), tx, spent)


# epoch accounts (section 1): m / QP' / coin' / (2^30 + 16 d + v)' / b' / branch' / index', d = (H - B0) // 144 and b = (H - B0) % 144 for the
# restore's block H. Index 0 of the receiving branch of each is spent once through E, the same way the other addresses are (the loop
# over V["addresses"] above does not include them, so their keys sign nowhere else).
seed0 = bytes.fromhex(V["addresses"][0]["seed"])
for v in V["epoch"]:
    d_, b_ = divmod(v["H"] - v["B0"], 144)
    assert (v["day"], v["block_of_day"]) == (d_, b_) and w.epoch_path(v["H"], v["device_index"], v["B0"]) == (v["account"], b_)
    assert v["account"] == (1 << 30) + 16 * d_ + v["device_index"] and v["path"] == "m/%d'/0'/%d'/%d'/0'/0'" % (w.QP, v["account"], b_)
    assert w.vector(seed0, 0, h=v["h"], account=v["account"], block=b_)["q"] == v["q"]
    d, s, hE, pt = keys_of(v)
    cE = bytes([0xe3]) + w.gate_of(s)[0] + w.leaf(0xe4, bytes.fromhex(v["W_content"]))[:16]
    assert cE.hex() == v["E_control_block"]
    spent = [(50000, b"\x53\x20" + bytes.fromhex(v["q"]))]
    tx = t.new_tx(1); m = t.m_of(tx, spent, 0, 0, None)
    tx.witnesses[0] = [qs.sign_e(d, cE, m), cE]
    accept("epoch H=%d v=%d E" % (v["H"], v["device_index"]), tx, spent)
e1, e2, e5 = V["epoch"]
B0 = e1["B0"]
# two blocks of one day and two device indices at one block all give different accounts and addresses
assert (e1["H"], e1["device_index"], e2["H"], e2["device_index"], e5["H"], e5["device_index"]) == (
    w.EPOCH_H1, 0, w.EPOCH_H2, 0, w.EPOCH_H1, 5)
assert e1["day"] == e2["day"] == e5["day"] and e1["block_of_day"] != e2["block_of_day"]
assert len({e["q"] for e in V["epoch"]}) == 3 and len({e["path"] for e in V["epoch"]}) == 3
# the account stays below 2^31 at the largest day the path allows
assert w.epoch_path(B0 + 144 * ((1 << 26) - 1) + 143, 15, B0) == ((1 << 31) - 1, 143)
for bad in ((B0 - 1, 0), (B0, 16), (B0, -1), (B0 + 144 * (1 << 26), 0)):
    try:
        w.epoch_path(bad[0], bad[1], B0)
    except AssertionError:
        continue
    raise AssertionError("epoch_path accepted %r" % (bad,))

# discovery: the founding sweep's nLockTime is its restore block H, so a later restore that sees a sweep from a known address with
# nLockTime L >= B0 derives index 0 of the epoch accounts (L, v) for v = 0..15, 16 addresses, and matches the sweep's outputs.
sweep_out, sweep_lock = bytes.fromhex(e5["q"]), e5["H"]
cands = w.discovery_candidates(seed0, sweep_lock, B0)
assert len(cands) == 16
found = cands.get(sweep_out)
print("discovery: 16 addresses, sweep output matches device index", found)
ok &= found == 5
# a sweep that paid some other address (an ordinary payment with a height lock) finds nothing among the 16
assert bytes.fromhex(V["addresses"][0]["q"]) not in cands
# a sweep whose locktime is not a restore height finds nothing: the same output under L + 1 (the next block) or L - 1 matches no candidate
for L in (sweep_lock + 1, sweep_lock - 1, B0, B0 + 12345):
    assert sweep_out not in w.discovery_candidates(seed0, L, B0), L
# a locktime below B0, a time lock (500,000,000 and above) and zero are not restore heights: no candidates at all
for L in (0, B0 - 1, 500_000_000, 1_700_000_000):
    assert w.discovery_candidates(seed0, L, B0) == {}, L
# no 30-day limit: discovery reads the sweep's locktime only, so a sweep confirmed 100,000 blocks (about 2 years) after H is found as before
late_confirmation_height = sweep_lock + 100_000
assert w.discovery_candidates(seed0, sweep_lock, B0).get(sweep_out) == 5 and late_confirmation_height - sweep_lock > 30 * 144
# a sweep from the founding block of another day's account is found under its own lock only
assert bytes.fromhex(e1["q"]) in w.discovery_candidates(seed0, e1["H"], B0)
assert bytes.fromhex(e1["q"]) not in w.discovery_candidates(seed0, e2["H"], B0)


def tapleaf_spend(name, q, script, sibling, signers):
    """signers: script keys in witness order (reverse key order), each a (key, position) that signs the message."""
    spent = [(60000, b"\x53\x20" + q)]
    tx = t.new_tx(1)
    lh = r.leaf_hash(0xC0, script)
    m = r.bip341_sighash(tx, spent, 0, 0, None, lh)
    items = []
    for sg in signers:
        if sg is None:                       # a key that does not sign: two empty items
            items += [b"", b""]
            continue
        k, j = sg
        items += [qs.sign_with_mat(k["mats"][j], m), w.script_path(k, j)]
    tx.witnesses[0] = items + [script, bytes([0xC1]) + sibling]
    accept(name, tx, spent)


# vector 3(b): both script keys sign the 2-of-2 leaf, B first in the witness
b = V["qoptr"]["b"]
qa, qb = w.script_key(bytes.fromhex(b["QK_A"]["seed"]), 0), w.script_key(bytes.fromhex(b["QK_B"]["seed"]), 0)
assert qa["pubkey"].hex() == b["QK_A"]["key"] and qb["pubkey"].hex() == b["QK_B"]["key"]
script = bytes.fromhex(b["script"])
assert script == w.qmulti(2, [qa["pubkey"], qb["pubkey"]])
tapleaf_spend("qoptr(b) qmulti(2,QK_A,QK_B)", bytes.fromhex(b["q"]), script, bytes.fromhex(b["E_leaf_hash"]),
              [(qb, 0), (qa, 0)])

# vector 3(c): gamma and H from the W seed, the multi_a leaves (ungated and gated), the qmulti leaf; the qmulti leaf spends (the Schnorr
# leaves are checked by the consensus node in core-tests/feature_qop_gated.py, which the reference script interpreter does not run)
c = V["qoptr"]["c"]
s_c = bytes.fromhex(c["W_seed_s"])
assert qs.script_gate(s_c).hex() == c["gamma"] and hashlib.sha256(bytes.fromhex(c["gamma"])).hexdigest() == c["H"]
assert len(bytes.fromhex(c["gamma"])) == 32 and bytes.fromhex(c["gamma"]) != qs.tagged_hash("QOP/wallet/gate", s_c)
xs = [w.derive(bytes.fromhex(b["QK_A"]["seed"]), [w.QP, 0, 0, 0, 0, 2 + i]) for i in range(3)]
assert [w.ser33(w.pmul(x))[1:].hex() for x in xs] == c["schnorr_xonly"]
ma = qs.multi_a(2, [bytes.fromhex(k) for k in c["schnorr_xonly"]])
assert ma.hex() == c["multi_a_script"] and qs.gate_script(bytes.fromhex(c["H"]), ma).hex() == c["gated_script"]
assert len(bytes.fromhex(c["gated_script"])) - len(ma) == 39
qa3 = w.script_key(bytes.fromhex(c["QK_A"]["seed"]), 1)
qb3 = w.script_key(bytes.fromhex(c["QK_B"]["seed"]), 1)
qc3 = w.script_key(bytes.fromhex(c["QK_C"]["seed"]), 2)
assert [k["pubkey"].hex() for k in (qa3, qb3, qc3)] == [c["QK_A"]["key"], c["QK_B"]["key"], c["QK_C"]["key"]]
qscript = bytes.fromhex(c["qmulti_script"])
assert qscript == w.qmulti(2, [qa3["pubkey"], qb3["pubkey"], qc3["pubkey"]])
for qn, lh in (("q_ungated", "multi_a_leaf_hash"), ("q_gated", "gated_leaf_hash")):
    assert w.branch(bytes.fromhex(c[lh]), w.leaf(0xc0, qscript)).hex() == c[qn]
# the keys sign once: the qmulti leaf is spent under the ungated address only (the gated address shares the same leaf)
tapleaf_spend("qoptr(c) q_ungated qmulti(2,QK_A,QK_B,QK_C) leaf, keys C and B", bytes.fromhex(c["q_ungated"]), qscript,
              bytes.fromhex(c["multi_a_leaf_hash"]), [(qc3, 0), (qb3, 0), None])

# h=2 script key at position 1 in a single-key <QK> OP_CHECKSIGQOP leaf beside an arbitrary sibling
sv = [x for x in V["script_keys"] if x["h"] == 2][0]
k2 = w.script_key(bytes.fromhex(sv["seed"]), 0, 2)
assert k2["pubkey"].hex() == sv["key"]
script = w.qpk(k2["pubkey"]); sib = b"\x77" * 32
tapleaf_spend("h=2 script key position 1 qpk", w.branch(w.leaf(0xc0, script), sib), script, sib, [(k2, 1)])
raise SystemExit(0 if ok else 1)
