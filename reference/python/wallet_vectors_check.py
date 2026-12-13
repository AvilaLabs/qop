#!/usr/bin/env python3
"""Spend each address in wallet_vectors.json through E and through W (tree addresses at positions 0 and 2 on separate coins, the
single form once), the qoptr 2-of-2 example through its
tapscript leaf, and an h=2 script key (position 1) through a single-key tapscript leaf, with keys derived per
bip/qop-wallet.md, and check every spend with the consensus reference (qop_ref). Each key and position signs once."""
import json, os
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
    hE = w.leaf(0xe2, w.ser33(w.pmul(d)))
    return d, s, hE, qs.tagged_hash("QOP/seed", hE)[:16]


for v in V["addresses"]:
    d, s, hE, pt = keys_of(v)
    h = v["h"]; cW = bytes([0xe5]) + hE
    cE = bytes([0xe3]) + w.leaf(0xe4, bytes.fromhex(v["W_content"]))
    q = bytes.fromhex(v["q"])
    if h:
        mats = [w.w_mat(s, qs.tagged_hash("QOP/seed", hE + struct.pack(">I", j))[:16], h, j) for j in range(2 ** h)]
        levels = w.tree_levels(pt, [m["K"] for m in mats])
        assert qs.tagged_hash("QOP/tree", pt + bytes([h]) + levels[h][0]).hex() == v["W_content"]
    else:
        mats = [w.w_mat(s, pt, 0, 0)]
    # E signs one coin. Each W position signs exactly one message, on its own coin: tree addresses spend positions 0 and
    # 2 (a seed restore continues at p + 2, so position 1 is skipped and never reused); the single form spends once.
    spent = [(50000, b"\x53\x20" + q)]
    tx = t.new_tx(1); m = t.m_of(tx, spent, 0, 0, None)
    tx.witnesses[0] = [qs.sign_e(d, cE, m), cE]
    accept("%s E" % v["path"], tx, spent)
    for n, j in enumerate((0, 2) if h else (0,)):
        spent = [(50000 + 1000 * (n + 1), b"\x53\x20" + q)]          # a separate coin per position
        tx = t.new_tx(1); m = t.m_of(tx, spent, 0, 0, None)
        sig = qs.sign_with_mat(mats[j], m)
        if h:
            tpath = struct.pack(">I", j) + b"".join(levels[l - 1][(j >> (l - 1)) ^ 1] for l in range(1, h + 1))
            tx.witnesses[0] = [sig, tpath, cW]
        else:
            tx.witnesses[0] = [sig, cW]
        accept("%s W h=%d position %d" % (v["path"], h, j), tx, spent)


def tapleaf_spend(name, q, script, sibling, signers):
    """signers: script keys in witness order (reverse key order), each a (key, position) that signs the message."""
    spent = [(60000, b"\x53\x20" + q)]
    tx = t.new_tx(1)
    lh = r.leaf_hash(0xC0, script)
    m = r.bip341_sighash(tx, spent, 0, 0, None, lh)
    items = []
    for k, j in signers:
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

# h=2 script key at position 1 in a single-key <QK> OP_CHECKSIGQOP leaf beside an arbitrary sibling
sv = [x for x in V["script_keys"] if x["h"] == 2][0]
k2 = w.script_key(bytes.fromhex(sv["seed"]), 0, 2)
assert k2["pubkey"].hex() == sv["key"]
script = w.qpk(k2["pubkey"]); sib = b"\x77" * 32
tapleaf_spend("h=2 script key position 1 qpk", w.branch(w.leaf(0xc0, script), sib), script, sib, [(k2, 1)])
raise SystemExit(0 if ok else 1)
