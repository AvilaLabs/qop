#!/usr/bin/env python3
"""Derivation test vectors for bip/qop-wallet.md (draft 3). Seed -> BIP 32 hardened keys -> E key P, W key K (single form)
or tree content, program q and address. The BIP 43 purpose is a placeholder (QP = 9000') until one is assigned, so
these vectors change when it is. Uses only hashlib/hmac plus this folder's reference signer helpers."""
import hashlib
import hmac
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "..", "vectors")
sys.path.insert(0, HERE)
from qop_sign import tagged_hash  # noqa: E402

P_FIELD = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
QP = 9000          # placeholder purpose


def padd(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P_FIELD == 0: return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, P_FIELD) % P_FIELD
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P_FIELD) % P_FIELD
    x = (lam * lam - a[0] - b[0]) % P_FIELD
    return (x, (lam * (a[0] - x) - a[1]) % P_FIELD)


def pmul(k, pt=G):
    r = None
    while k:
        if k & 1: r = padd(r, pt)
        pt = padd(pt, pt); k >>= 1
    return r


def ser33(pt):
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def master(seed):
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return int.from_bytes(I[:32], "big"), I[32:]


def ckd_hardened(k, c, i):
    I = hmac.new(c, b"\x00" + k.to_bytes(32, "big") + struct.pack(">I", i | 0x80000000), hashlib.sha512).digest()
    return (int.from_bytes(I[:32], "big") + k) % N, I[32:]


def derive(seed, path):
    k, c = master(seed)
    for i in path:
        k, c = ckd_hardened(k, c, i)
    return k


def leaf(ver, content):
    return tagged_hash("TapLeaf", bytes([ver, len(content)]) + content)


def branch(a, b):
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


def F(ps, i, j, x):
    return hashlib.sha256(ps + struct.pack(">HH", i, j) + x).digest()[:16]


def chain_secrets(s, h, j):
    """x_i = H_QOP/wallet/chain(s || byte(h) || be32(j) || byte(i))[0:16] (bip/qop-wallet.md section 1)."""
    return [tagged_hash("QOP/wallet/chain", s + bytes([h]) + struct.pack(">I", j) + bytes([i]))[:16]
            for i in range(16)]


def w_mat(s, ps, h, j):
    secrets = chain_secrets(s, h, j)
    tips = b""
    for i in range(16):
        t = secrets[i]
        for step in range(255):
            t = F(ps, i, step, t)
        tips += t
    return {"ps": ps, "secrets": secrets, "tips": tips, "K": tagged_hash("QOP/key", ps + tips)}


def w_key(s, ps, h, j):
    return w_mat(s, ps, h, j)["K"]


def tree_levels(pt, keys):
    """Leaf, node levels (16-byte hashes) of a tree over the 2^h keys K_j, as in bip/qop.md section 3.2."""
    level = [tagged_hash("QOP/leaf", pt + struct.pack(">I", j) + K)[:16] for j, K in enumerate(keys)]
    levels = [level]
    for l in range(1, len(keys).bit_length()):
        level = [tagged_hash("QOP/node", pt + bytes([l]) + struct.pack(">I", p) + level[2 * p] + level[2 * p + 1])[:16]
                 for p in range(len(level) // 2)]
        levels.append(level)
    return levels


def tree_content(s, sibs, pt, h):
    keys = [w_key(s, tagged_hash("QOP/seed", sibs + struct.pack(">I", j))[:16], h, j) for j in range(2 ** h)]
    return tagged_hash("QOP/tree", pt + bytes([h]) + tree_levels(pt, keys)[h][0])


def bech32m_v3(hrp, prog):
    CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

    def polymod(v):
        g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
        c = 1
        for x in v:
            b = c >> 25; c = (c & 0x1ffffff) << 5 ^ x
            for i in range(5):
                c ^= g[i] if (b >> i) & 1 else 0
        return c
    acc = bits = 0; data = [3]
    for b in prog:
        acc = acc << 8 | b; bits += 8
        while bits >= 5:
            bits -= 5; data.append(acc >> bits & 31)
    if bits: data.append(acc << (5 - bits) & 31)
    hv = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    pm = polymod(hv + data + [0] * 6) ^ 0x2bc830a3
    return hrp + "1" + "".join(CH[d] for d in data + [pm >> 5 * (5 - i) & 31 for i in range(6)])


def vector(seed, index, h=0, change=0, account=0, coin=0):
    base = [QP, coin, account, change, index]
    d = derive(seed, base + [0])
    s = derive(seed, base + [1]).to_bytes(32, "big")
    P = pmul(d)
    hE = leaf(0xe2, ser33(P))
    sibs = hE                                  # W's control block 0xe5 || hE in the default [E, W]
    pt = tagged_hash("QOP/seed", sibs)[:16]
    content = w_key(s, pt, 0, 0) if h == 0 else tree_content(s, sibs, pt, h)
    hW = leaf(0xe4, content)
    q = branch(hE, hW)
    return {"seed": seed.hex(), "path": "m/%d'/%d'/%d'/%d'/%d'" % tuple(base), "h": h,
            "E_pubkey": ser33(P).hex(), "W_content": content.hex(), "q": q.hex(),
            "address": bech32m_v3("bc" if coin == 0 else "tb", q)}


def script_key(seed, index, h=0, account=0, coin=0):
    """Script key at m/QP'/coin'/account'/2'/index' (bip/qop-wallet.md section 1). Returns pt, C, public key and the
    per-position material for signing."""
    path = [QP, coin, account, 2, index]
    s = derive(seed, path).to_bytes(32, "big")
    pt = tagged_hash("QOP/wallet/pt", s + bytes([h]))[:16]
    if h == 0:
        mats = [w_mat(s, pt, 0, 0)]
        C = mats[0]["K"]
        levels = None
    else:
        mats = [w_mat(s, tagged_hash("QOP/seed", pt + struct.pack(">I", j))[:16], h, j) for j in range(2 ** h)]
        levels = tree_levels(pt, [m["K"] for m in mats])
        C = tagged_hash("QOP/tree", pt + bytes([h]) + levels[h][0])
    return {"path": "m/%d'/%d'/%d'/2'/%d'" % (QP, coin, account, index), "h": h, "pt": pt, "C": C, "pubkey": pt + C,
            "mats": mats, "levels": levels}


def script_path(k, j):
    """Path item for position j: be32(j) || N_1 .. N_h (empty for the single form)."""
    if k["h"] == 0:
        return b""
    out = struct.pack(">I", j)
    for l in range(1, k["h"] + 1):
        out += k["levels"][l - 1][(j >> (l - 1)) ^ 1]
    return out


OP_CHECKSIGQOP, OP_TOALTSTACK, OP_FROMALTSTACK, OP_ADD, OP_NUMEQUAL = 0xbb, 0x6b, 0x6c, 0x93, 0x9c


def push(b):
    assert len(b) == 48
    return bytes([0x30]) + b


def qpk(key):
    return push(key) + bytes([OP_CHECKSIGQOP])


def qmulti(k, keys):
    sc = push(keys[0]) + bytes([OP_CHECKSIGQOP, OP_TOALTSTACK])
    for key in keys[1:]:
        sc += push(key) + bytes([OP_CHECKSIGQOP, OP_FROMALTSTACK, OP_ADD, OP_TOALTSTACK])
    assert 1 <= k <= 16
    return sc + bytes([OP_FROMALTSTACK, 0x50 + k, OP_NUMEQUAL])


def e_leaf_hash(seed, index, account=0, coin=0):
    d = derive(seed, [QP, coin, account, 0, index, 0])
    return leaf(0xe2, ser33(pmul(d)))


def qoptr_examples(seed1, seed2):
    out = {}
    # (a) qoptr({e(KEY),w(KEY)}), address index 0: w(KEY) is the default h = 2 tree, so this is the default address
    hE = e_leaf_hash(seed1, 0)
    default = vector(seed1, 0, h=2)
    q = bytes.fromhex(default["q"])
    s = derive(seed1, [QP, 0, 0, 0, 0, 1]).to_bytes(32, "big")
    pt = tagged_hash("QOP/seed", hE)[:16]          # W's control block is 0xe5 || hE
    assert branch(hE, leaf(0xe4, tree_content(s, hE, pt, 2))) == q and bech32m_v3("bc", q) == default["address"]
    out["a"] = {"descriptor": "qoptr({e(KEY),w(KEY)})", "key_path": default["path"], "q": q.hex(),
                "address": bech32m_v3("bc", q), "equals_default_address": True}
    # (b) qoptr({e(KEY),qmulti(2,QK_A,QK_B)})
    qa, qb = script_key(seed1, 0), script_key(seed2, 0)
    script = qmulti(2, [qa["pubkey"], qb["pubkey"]])
    hS = leaf(0xc0, script)
    q = branch(hE, hS)
    out["b"] = {"descriptor": "qoptr({e(KEY),qmulti(2,QK_A,QK_B)})", "key_path": default["path"],
                "E_leaf_hash": hE.hex(), "QK_A": {"seed": seed1.hex(), "path": qa["path"], "key": qa["pubkey"].hex()},
                "QK_B": {"seed": seed2.hex(), "path": qb["path"], "key": qb["pubkey"].hex()},
                "script": script.hex(), "script_leaf_hash": hS.hex(), "q": q.hex(), "address": bech32m_v3("bc", q)}
    return out


def script_key_vectors(seed):
    out = []
    for index, h in ((0, 0), (1, 0), (0, 2)):
        k = script_key(seed, index, h)
        v = {"seed": seed.hex(), "path": k["path"], "h": h, "pt": k["pt"].hex(), "C": k["C"].hex(),
             "key": k["pubkey"].hex()}
        if h:
            v["leaf_hashes"] = [x.hex() for x in k["levels"][0]]
        out.append(v)
    return out


if __name__ == "__main__":
    seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f")       # BIP 32 test vector 1 seed
    seed2 = bytes.fromhex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2"
                          "9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542")   # test vector 2 seed
    # one height per branch (qop-wallet.md section 1): 0' receive and 1' change are h = 2 (the default qop(KEY)); the single
    # form qop(KEY,0) has its own branch, 3' here (h = 0), so no branch holds two heights
    out = {"addresses": [vector(seed, 0, h=2), vector(seed, 1, h=2), vector(seed, 0, h=2, change=1),
                         vector(seed, 1, h=2, change=1), vector(seed, 0, h=2, coin=1), vector(seed, 0, h=0, change=3)],
           "script_keys": script_key_vectors(seed),
           "qoptr": qoptr_examples(seed, seed2)}
    json.dump(out, open(os.path.join(VEC, "wallet_vectors.json"), "w"), indent=1)
    for v in out["addresses"]:
        print(v["path"], "h=%d" % v["h"], v["address"])
    for v in out["script_keys"]:
        print(v["path"], "h=%d" % v["h"], v["key"])
    for k, v in out["qoptr"].items():
        print("qoptr", k, v["address"])
