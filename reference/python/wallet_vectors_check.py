#!/usr/bin/env python3
"""Spend each address in wallet_vectors.json through E and through W (tree addresses at positions 0 and 2 on separate coins, the
single form once), the qoptr 2-of-2 example through its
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


# epoch accounts (section 1): account 2^30 + 16 t0 + v, index 0 of the receiving branch. Each is spent once through E, the same way
# the other addresses are (the loop over V["addresses"] above does not include them, so their keys sign nowhere else).
seed0 = bytes.fromhex(V["addresses"][0]["seed"])
for v in V["epoch"]:
    assert v["account"] == (1 << 30) + 16 * v["t0"] + v["device_index"] and v["path"] == "m/%d'/0'/%d'/0'/0'" % (w.QP, v["account"])
    assert w.vector(seed0, 0, h=v["h"], account=v["account"])["q"] == v["q"]
    d, s, hE, pt = keys_of(v)
    cE = bytes([0xe3]) + w.gate_of(s)[0] + w.leaf(0xe4, bytes.fromhex(v["W_content"]))[:16]
    assert cE.hex() == v["E_control_block"]
    spent = [(50000, b"\x53\x20" + bytes.fromhex(v["q"]))]
    tx = t.new_tx(1); m = t.m_of(tx, spent, 0, 0, None)
    tx.witnesses[0] = [qs.sign_e(d, cE, m), cE]
    accept("epoch t0=%d v=%d E" % (v["t0"], v["device_index"]), tx, spent)
assert [e["device_index"] for e in V["epoch"]] == [0, 5] and len({e["q"] for e in V["epoch"]}) == 2

# discovery: a sweep from a known address pays the index-0 address of device index 5 on day t0; a later restore sees it in a block of
# day t0 + 10, derives the 480 index-0 addresses of the 30 days up to that day for all 16 device indices, and matches the output
e5 = V["epoch"][1]
sweep_day = e5["t0"] + 10
sweep_out = bytes.fromhex(e5["q"])
cands = {}
for t_ in w.discovery_window(sweep_day):
    for v_ in range(16):
        cands[bytes.fromhex(w.epoch_vector(seed0, t_, v_)["q"])] = (t_, v_)
assert len(cands) == 480 and len(list(w.discovery_window(sweep_day))) == 30
found = cands.get(sweep_out)
print("discovery: 480 addresses, sweep output matches", found)
ok &= found == (e5["t0"], 5)
# the window is 30 days: a sweep in a block 30 days after t0 is outside the reach of t0
assert e5["t0"] in w.discovery_window(e5["t0"] + 29) and e5["t0"] not in w.discovery_window(e5["t0"] + 30)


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
