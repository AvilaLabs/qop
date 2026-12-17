#!/usr/bin/env python3
"""Derivation test vectors for bip/qop-wallet.md. Seed -> BIP 32 hardened keys -> E key P, W tree content, program q and address. The BIP 43 purpose is a placeholder (QP = 9000') until one is assigned, so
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
from qop_sign import tagged_hash, script_gate, gate_script, multi_a  # noqa: E402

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


def dated_secrets(s, h, j, kind, *idx):
    """x_i = H_QOP/wallet/dated(s || byte(h) || be32(j) || byte(kind) || be32(idx).. || byte(i))[0:16] (section 1)."""
    pre = s + bytes([h]) + struct.pack(">I", j) + bytes([kind]) + b"".join(struct.pack(">I", x) for x in idx)
    return [tagged_hash("QOP/wallet/dated", pre + bytes([i]))[:16] for i in range(16)]


def w_mat(s, ps, h, j, secrets=None):
    secrets = secrets or chain_secrets(s, h, j)
    tips = b""
    for i in range(16):
        t = secrets[i]
        for step in range(255):
            t = F(ps, i, step, t)
        tips += t
    return {"ps": ps, "secrets": secrets, "tips": tips, "K": tagged_hash("QOP/key", ps + tips)}


def w_key(s, ps, h, j):
    return w_mat(s, ps, h, j)["K"]


def tree_levels(pt, keys, cert=False):
    """Leaf, node levels (16-byte hashes) of a tree over the 2^h keys K_j, as in bip/qop.md section 3.2. cert: the last
    key is the certificate key, whose leaf has tag QOP/certleaf (section 3.2.1)."""
    level = [tagged_hash("QOP/certleaf" if cert and j == len(keys) - 1 else "QOP/leaf", pt + struct.pack(">I", j) + K)[:16]
             for j, K in enumerate(keys)]
    levels = [level]
    for l in range(1, len(keys).bit_length()):
        level = [tagged_hash("QOP/node", pt + bytes([l]) + struct.pack(">I", p) + level[2 * p] + level[2 * p + 1])[:16]
                 for p in range(len(level) // 2)]
        levels.append(level)
    return levels


def cert_key(s, sibs, h):
    """The certificate key at j = 2^h - 1: chain secrets of kind 1, public seed H_QOP/seed(c[1:] || be32(j))."""
    j = 2 ** h - 1
    return w_mat(s, tagged_hash("QOP/seed", sibs + struct.pack(">I", j))[:16], h, j, dated_secrets(s, h, j, 1))["K"]


def wallet_keys(s, sibs, h):
    """The 2^h keys of a wallet W tree: ordinary keys at 0..2^h-2 and the certificate key last."""
    keys = [w_key(s, tagged_hash("QOP/seed", sibs + struct.pack(">I", j))[:16], h, j) for j in range(2 ** h - 1)]
    return keys + [cert_key(s, sibs, h)]


def tree_content(s, sibs, pt, h):
    return tagged_hash("QOP/tree", pt + bytes([h]) + tree_levels(pt, wallet_keys(s, sibs, h), True)[h][0])


def gate_of(s):
    """kappa = H_QOP/wallet/gate(s)[0:16] from the W seed s, and g = H_QOP/gate(kappa)[0:16] (bip/qop-wallet.md section 1)."""
    kappa = tagged_hash("QOP/wallet/gate", s)[:16]
    return kappa, tagged_hash("QOP/gate", kappa)[:16]


def sib(x16):
    return tagged_hash("QOP/sib", x16)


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


def vector(seed, index, h=2, change=0, account=0, coin=0, block=None):
    """A wallet W address. Every wallet W tree has height 1 to 24 (the single form is gone) and a certificate key last.
    block: the epoch account's block level b' (section 1), between the account and the branch; None for an ordinary account."""
    assert 1 <= h <= 24
    base = [QP, coin, account] + ([] if block is None else [block]) + [change, index]
    d = derive(seed, base + [0])
    s = derive(seed, base + [1]).to_bytes(32, "big")
    P = pmul(d)
    kappa, g = gate_of(s)
    hE = leaf(0xe2, ser33(P) + g)
    sibs = hE                                  # W's control block 0xe5 || hE in the default [E, W]
    pt = tagged_hash("QOP/seed", sibs)[:16]
    content = tree_content(s, sibs, pt, h)
    hW = leaf(0xe4, content)
    q = branch(hE, sib(hW[:16]))
    return {"seed": seed.hex(), "path": "m/" + "/".join("%d'" % x for x in base), "h": h,
            "E_pubkey": ser33(P).hex(), "gate_kappa": kappa.hex(), "E_control_block": (bytes([0xe3]) + kappa + hW[:16]).hex(), "W_content": content.hex(), "q": q.hex(),
            "address": bech32m_v3("bc" if coin == 0 else "tb", q)}


def epoch_path(H, v, B0):
    """The account and block levels of the epoch path m / QP' / coin' / (2^30 + 16 d + v)' / b' / branch' / index' of a restore
    at block height H with device index v (bip/qop-wallet.md section 1): d = (H - B0) // 144 is the day, b = (H - B0) % 144 the
    block of the day. Returns (account, b)."""
    assert H >= B0 and 0 <= v < 16
    d, b = divmod(H - B0, 144)
    assert d < 1 << 26
    return (1 << 30) + 16 * d + v, b


def epoch_vector(seed, H, v, B0, h=2):
    """The first address (receiving branch, index 0) of the epoch account of the restore at block H, device index v."""
    account, b = epoch_path(H, v, B0)
    out = vector(seed, 0, h=h, account=account, block=b)
    out.update({"H": H, "B0": B0, "day": (H - B0) // 144, "block_of_day": b, "device_index": v, "account": account})
    return out


def is_height_lock(L, B0):
    """A founding sweep's nLockTime names its restore block: a height lock (below 500,000,000) of B0 or more."""
    return B0 <= L < 500_000_000


def discovery_candidates(seed, L, B0, h=2):
    """Index 0 of the epoch accounts (L, v) for the 16 device indices, keyed by program q, for a sweep whose nLockTime is L; empty
    when L is not a height lock of B0 or more. The sweep's confirmation height plays no part: nothing limits how late it confirms."""
    if not is_height_lock(L, B0):
        return {}
    return {bytes.fromhex(epoch_vector(seed, L, v, B0, h)["q"]): v for v in range(16)}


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


def sgate_of(s):
    """gamma = H_QOP/wallet/sgate(s), all 32 bytes (bip/qop-wallet.md section 1)."""
    return script_gate(s)


def multi_a_script(k, keys):
    return multi_a(k, keys)


def e_leaf_hash(seed, index, account=0, coin=0):
    d = derive(seed, [QP, coin, account, 0, index, 0])
    kappa, g = gate_of(derive(seed, [QP, coin, account, 0, index, 1]).to_bytes(32, "big"))
    return leaf(0xe2, ser33(pmul(d)) + g)


def qoptr_examples(seed1, seed2):
    out = {}
    # (a) qoptr({e(KEY),w(KEY)}), address index 0: w(KEY) is the default h = 2 tree, so this is the default address
    hE = e_leaf_hash(seed1, 0)
    default = vector(seed1, 0, h=2)
    q = bytes.fromhex(default["q"])
    s = derive(seed1, [QP, 0, 0, 0, 0, 1]).to_bytes(32, "big")
    pt = tagged_hash("QOP/seed", hE)[:16]          # W's control block is 0xe5 || hE
    assert branch(hE, sib(leaf(0xe4, tree_content(s, hE, pt, 2))[:16])) == q and bech32m_v3("bc", q) == default["address"]
    out["a"] = {"descriptor": "qoptr({e(KEY),w(KEY)})", "key_path": default["path"], "q": q.hex(),
                "address": bech32m_v3("bc", q), "equals_default_address": True}
    # (b) qoptr({e(KEY),qmulti(2,QK_A,QK_B)})
    qa, qb = script_key(seed1, 0), script_key(seed2, 0)
    script = qmulti(2, [qa["pubkey"], qb["pubkey"]])
    hS = leaf(0xc0, script)
    q = branch(hE, hS)
    kappa, _ = gate_of(s)
    out["b"] = {"descriptor": "qoptr({e(KEY),qmulti(2,QK_A,QK_B)})", "key_path": default["path"],
                "E_control_block": (bytes([0xe3]) + kappa + hS).hex(),
                "E_leaf_hash": hE.hex(), "QK_A": {"seed": seed1.hex(), "path": qa["path"], "key": qa["pubkey"].hex()},
                "QK_B": {"seed": seed2.hex(), "path": qb["path"], "key": qb["pubkey"].hex()},
                "script": script.hex(), "script_leaf_hash": hS.hex(), "q": q.hex(), "address": bech32m_v3("bc", q)}
    # (c) qoptr({multi_a(2,A,B,C),qmulti(2,QK_A,QK_B,QK_C)}) and the same with the Schnorr leaf gated:
    # qoptr({and_v(v:sha256(H),multi_a(2,A,B,C)),qmulti(2,QK_A,QK_B,QK_C)}), H = SHA256(gamma), gamma = H_QOP/wallet/sgate(s)
    qa3, qb3, qc3 = script_key(seed1, 1), script_key(seed2, 1), script_key(seed1, 2)     # keys of their own: (b) spends the first two
    qmulti_script = qmulti(2, [qa3["pubkey"], qb3["pubkey"], qc3["pubkey"]])
    hQ = leaf(0xc0, qmulti_script)
    xs = [(derive(seed1, [QP, 0, 0, 0, 0, 2 + i]), ) for i in range(3)]       # test Schnorr keys: hardened children 2', 3', 4' of the address
    xonly = [ser33(pmul(x[0]))[1:] for x in xs]
    gamma = sgate_of(s)
    H = hashlib.sha256(gamma).digest()
    ungated, gated = multi_a_script(2, xonly), gate_script(H, multi_a_script(2, xonly))
    h_un, h_ga = leaf(0xc0, ungated), leaf(0xc0, gated)
    q_un, q_ga = branch(h_un, hQ), branch(h_ga, hQ)
    out["c"] = {"descriptor_ungated": "qoptr({multi_a(2,A,B,C),qmulti(2,QK_A,QK_B,QK_C)})",
                "descriptor_gated": "qoptr({and_v(v:sha256(H),multi_a(2,A,B,C)),qmulti(2,QK_A,QK_B,QK_C)})",
                "W_seed_s": s.hex(), "gamma": gamma.hex(), "H": H.hex(),
                "schnorr_paths": ["%s/%d'" % (default["path"], 2 + i) for i in range(3)],
                "schnorr_xonly": [k.hex() for k in xonly],
                "QK_A": {"seed": seed1.hex(), "path": qa3["path"], "key": qa3["pubkey"].hex()},
                "QK_B": {"seed": seed2.hex(), "path": qb3["path"], "key": qb3["pubkey"].hex()},
                "QK_C": {"seed": seed1.hex(), "path": qc3["path"], "key": qc3["pubkey"].hex()},
                "qmulti_script": qmulti_script.hex(), "qmulti_leaf_hash": hQ.hex(),
                "multi_a_script": ungated.hex(), "multi_a_leaf_hash": h_un.hex(), "q_ungated": q_un.hex(), "address_ungated": bech32m_v3("bc", q_un),
                "gated_script": gated.hex(), "gated_leaf_hash": h_ga.hex(), "q_gated": q_ga.hex(), "address_gated": bech32m_v3("bc", q_ga)}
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


# the epoch vectors: B0 is a test value; H1 and H2 are blocks b = 10 and b = 110 of day 12345, the third vector has device index 5
EPOCH_B0 = 1_000_000
EPOCH_H1 = EPOCH_B0 + 144 * 12345 + 10
EPOCH_H2 = EPOCH_B0 + 144 * 12345 + 110


if __name__ == "__main__":
    seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f")       # BIP 32 test vector 1 seed
    seed2 = bytes.fromhex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2"
                          "9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542")   # test vector 2 seed
    # one height per address branch (qop-wallet.md section 1): 0' receive and 1' change are h = 2 (the default qop(KEY)),
    # and branch 3' holds h = 3
    out = {"addresses": [vector(seed, 0, h=2), vector(seed, 1, h=2), vector(seed, 0, h=2, change=1),
                         vector(seed, 1, h=2, change=1), vector(seed, 0, h=2, coin=1), vector(seed, 0, h=3, change=3)],
           "epoch": [epoch_vector(seed, EPOCH_H1, 0, EPOCH_B0), epoch_vector(seed, EPOCH_H2, 0, EPOCH_B0),
                     epoch_vector(seed, EPOCH_H1, 5, EPOCH_B0)],
           "script_keys": script_key_vectors(seed),
           "qoptr": qoptr_examples(seed, seed2)}
    json.dump(out, open(os.path.join(VEC, "wallet_vectors.json"), "w"), indent=1)
    for v in out["addresses"]:
        print(v["path"], "h=%d" % v["h"], v["address"])
    for v in out["epoch"]:
        print("epoch H=%d v=%d" % (v["H"], v["device_index"]), v["path"], v["address"])
    for v in out["script_keys"]:
        print(v["path"], "h=%d" % v["h"], v["key"])
    for k, v in out["qoptr"].items():
        print("qoptr", k, v.get("address") or (v["address_ungated"], v["address_gated"]))
