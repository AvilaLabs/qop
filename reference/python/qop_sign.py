"""Honest signer for QOP test vectors (bip/qop.md sections 3, 8). Not for production."""
import hashlib
import struct

from qop_ref import (G, N, compress, pt_add, pt_mul, pt_neg, tagged_hash, ser,
                      leaf_hash, branch_hash)


def _sha(b):
    return hashlib.sha256(b).digest()


def _F(ps, i, j, x):
    return _sha(ps + struct.pack(">HH", i, j) + x)[:16]


# ---- E (spec 3.1)

def e_pubkey(sk):
    return compress(pt_mul(sk, G))


def sign_e(sk, c, m, hash_type=0x00):
    """Recoverable Schnorr: R even-y, s = k + e*sk, e = H(R_x || ser(c) || m)."""
    k = int.from_bytes(tagged_hash("QOPref/nonce", sk.to_bytes(32, "big") + ser(c) + m), "big") % N
    R = pt_mul(k, G)
    if R[1] & 1:
        k = N - k
        R = pt_mul(k, G)
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("QOP/challenge", rx + ser(c) + m), "big") % N
    s = (k + e * sk) % N
    sig = rx + s.to_bytes(32, "big")
    return sig + (bytes([hash_type]) if hash_type else b"")


# ---- W (spec 3.2, 8)

def w_pt(c):
    """Address-wide seed pt (spec 3.2)."""
    return tagged_hash("QOP/seed", c[1:])[:16]


def w_material(seed, c, j=None):
    """Chain secrets, public seed, tips, key for one W key. j None = single form."""
    ps = w_pt(c) if j is None else tagged_hash("QOP/seed", c[1:] + struct.pack(">I", j))[:16]
    tag = b"\xff" if j is None else b"\x00" + struct.pack(">I", j)
    secrets = [_sha(seed + tag + struct.pack(">H", i))[:16] for i in range(16)]
    tips = b""
    for i in range(16):
        t = secrets[i]
        for jj in range(255):
            t = _F(ps, i, jj, t)
        tips += t
    K = tagged_hash("QOP/key", ps + tips)
    return {"ps": ps, "secrets": secrets, "tips": tips, "K": K}


def _be32(x):
    return struct.pack(">I", x)


def tree_build(seed, c, h):
    """All levels of the tree for 2^h keys. levels[0] = leaf hashes, levels[h] = [r_top]."""
    pt = w_pt(c)
    level = [tagged_hash("QOP/leaf", pt + _be32(j) + w_material(seed, c, j)["K"])[:16]
             for j in range(1 << h)]
    levels = [level]
    for l in range(1, h + 1):
        prev = levels[-1]
        levels.append([tagged_hash("QOP/node", pt + bytes([l]) + _be32(p) + prev[2 * p] + prev[2 * p + 1])[:16]
                       for p in range(len(prev) // 2)])
    return levels


def tree_content(seed, c, h):
    return tagged_hash("QOP/tree", w_pt(c) + bytes([h]) + tree_build(seed, c, h)[h][0])


def tree_path(seed, c, h, j):
    """path = be32(j) || N_1 .. N_h for position j."""
    levels = tree_build(seed, c, h)
    out = _be32(j)
    for l in range(1, h + 1):
        out += levels[l - 1][(j >> (l - 1)) ^ 1]
    return out


def sign_w(seed, c, m, hash_type=0x00, j=None, nth_valid=0):
    """Returns the signature item (266 or 267 bytes). nth_valid=0 is the smallest valid ctr."""
    return sign_with_mat(w_material(seed, c, j), m, hash_type, nth_valid)


def sign_with_mat(mat, m, hash_type=0x00, nth_valid=0):
    """Sign m with one key's material (smallest valid ctr, rho = salt)."""
    ps = mat["ps"]
    rho = tagged_hash("QOP/salt", ps + mat["tips"])[:8]
    found = 0
    for ctr in range(65536):
        cb = struct.pack(">H", ctr)
        d = tagged_hash("QOP/digits", ps + rho + m + cb)
        a = list(d[:16])
        if sum(a) == 2040:
            if found == nth_valid:
                break
            found += 1
    else:
        raise RuntimeError("no counter works")
    sig = rho + cb
    for i in range(16):
        t = mat["secrets"][i]
        for jj in range(a[i]):
            t = _F(ps, i, jj, t)
        sig += t
    return sig + (bytes([hash_type]) if hash_type else b"")


# ---- addresses

class Address:
    """Default tree [E, W]. h=None: single-key W. h>=1: tree-form W with 2^h keys."""

    def __init__(self, sk, seed, h=None):
        self.sk, self.seed, self.h = sk, seed, h
        self.e_leaf = leaf_hash(0xE2, e_pubkey(sk))
        self.c_w = bytes([0xE5]) + self.e_leaf
        if h is None:
            w_content = w_material(seed, self.c_w)["K"]
        else:
            w_content = tree_content(seed, self.c_w, h)
        self.w_leaf = leaf_hash(0xE4, w_content)
        self.c_e = bytes([0xE3]) + self.w_leaf
        self.q = branch_hash(self.e_leaf, self.w_leaf)
        self.spk = b"\x53\x20" + self.q

    def e_witness(self, m, hash_type=0x00):
        return [sign_e(self.sk, self.c_e, m, hash_type), self.c_e]

    def w_witness(self, m, hash_type=0x00, j=0, nth_valid=0):
        if self.h is None:
            return [sign_w(self.seed, self.c_w, m, hash_type, None, nth_valid), self.c_w]
        return [sign_w(self.seed, self.c_w, m, hash_type, j, nth_valid),
                tree_path(self.seed, self.c_w, self.h, j), self.c_w]


# ---- script keys (bip/qop-scripts.md section 1): pubkey = pt || r, 32 bytes

def _script_mat(seed, tag, ps):
    secrets = [_sha(seed + tag + struct.pack(">H", i))[:16] for i in range(16)]
    tips = b""
    for i in range(16):
        t = secrets[i]
        for jj in range(255):
            t = _F(ps, i, jj, t)
        tips += t
    return {"ps": ps, "secrets": secrets, "tips": tips, "K": tagged_hash("QOP/key", ps + tips)}


class ScriptKey:
    """OP_CHECKSIGQOP key, pubkey = pt || C (48 bytes). h=None: single key (ps = pt, C = K,
    empty path). h>=1: tree of 2^h keys with 16-byte leaves and nodes as in spec 3.2; C is the full 32-byte tree hash."""

    def __init__(self, seed, pt, h=None):
        assert len(pt) == 16
        self.seed, self.pt, self.h = seed, pt, h
        if h is None:
            self.mats = [_script_mat(seed, b"s", pt)]
            self.levels = None
            self.C = self.mats[0]["K"]
        else:
            self.mats = [_script_mat(seed, b"t" + _be32(j),
                                     tagged_hash("QOP/seed", pt + _be32(j))[:16])
                         for j in range(1 << h)]
            level = [tagged_hash("QOP/leaf", pt + _be32(j) + self.mats[j]["K"])[:16]
                     for j in range(1 << h)]
            self.levels = [level]
            for l in range(1, h + 1):
                prev = self.levels[-1]
                self.levels.append([
                    tagged_hash("QOP/node", pt + bytes([l]) + _be32(p) + prev[2 * p] + prev[2 * p + 1])[:16]
                    for p in range(len(prev) // 2)])
            self.C = tagged_hash("QOP/tree", pt + bytes([h]) + self.levels[h][0])
        self.pubkey = pt + self.C

    def path(self, j=None):
        if self.h is None:
            return b""
        out = _be32(j)
        for l in range(1, self.h + 1):
            out += self.levels[l - 1][(j >> (l - 1)) ^ 1]
        return out

    def sign(self, m, hash_type=0x00, j=None, nth_valid=0):
        """Returns (sig, path)."""
        mat = self.mats[0 if self.h is None else j]
        return sign_with_mat(mat, m, hash_type, nth_valid), self.path(j)


# ---- BIP 340 signer (for Schnorr checks inside tapscript tests)

def bip340_xonly(sk):
    return pt_mul(sk, G)[0].to_bytes(32, "big")


def bip340_sign(sk, m, hash_type=0x00):
    Pt = pt_mul(sk, G)
    d = sk if Pt[1] % 2 == 0 else N - sk
    k = int.from_bytes(tagged_hash("QOPref/bip340nonce", d.to_bytes(32, "big") + m), "big") % N
    R = pt_mul(k, G)
    if R[1] & 1:
        k = N - k
        R = pt_mul(k, G)
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + Pt[0].to_bytes(32, "big") + m), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big") + (bytes([hash_type]) if hash_type else b"")


class SparseScriptKey:
    """Tree-form script key with 2^h positions of which only position j is real (h up to 24).

    The sibling nodes are given (16-byte values in tests); C is computed from them."""

    def __init__(self, seed, pt, h, j, siblings):
        assert len(pt) == 16 and len(siblings) == h and 0 <= j < (1 << h)
        self.seed, self.pt, self.h, self.j, self.siblings = seed, pt, h, j, siblings
        self.mat = _script_mat(seed, b"t" + _be32(j), tagged_hash("QOP/seed", pt + _be32(j))[:16])
        r = tagged_hash("QOP/leaf", pt + _be32(j) + self.mat["K"])[:16]
        for l in range(1, h + 1):
            n = siblings[l - 1]
            left, right = (r, n) if (j >> (l - 1)) & 1 == 0 else (n, r)
            r = tagged_hash("QOP/node", pt + bytes([l]) + _be32(j >> l) + left + right)[:16]
        self.C = tagged_hash("QOP/tree", pt + bytes([h]) + r)
        self.pubkey = pt + self.C

    def path(self, j=None):
        return _be32(self.j) + b"".join(self.siblings)

    def sign(self, m, hash_type=0x00, j=None, nth_valid=0):
        return sign_with_mat(self.mat, m, hash_type, nth_valid), self.path()
