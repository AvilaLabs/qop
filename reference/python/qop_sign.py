"""Honest signer for QOP test vectors (bip/qop.md sections 3, 8). Not for production."""
import hashlib
import struct

import os
import pickle
import tempfile
from multiprocessing import Pool

from qop_ref import (DATED_MATURITY, G, N, compress, pt_add, pt_mul, pt_neg, tagged_hash, ser,
                      leaf_hash, branch_hash, e_control, gate_hash, sib_hash, dseed, DATED_H)


def _sha(b):
    return hashlib.sha256(b).digest()


def _F(ps, i, j, x):
    return _sha(ps + struct.pack(">HH", i, j) + x)[:16]


# ---- E (spec 3.1)

def e_pubkey(sk):
    return compress(pt_mul(sk, G))


def wallet_gate(seed):
    """kappa = H_QOP/wallet/gate(seed)[0:16] (wallet spec section 1), from the W seed."""
    return tagged_hash("QOP/wallet/gate", seed)[:16]


def script_gate(seed):
    """gamma = H_QOP/wallet/sgate(seed), all 32 bytes (wallet spec section 1), from the W seed; the gated tapscript leaf
    and_v(v:sha256(H),SCRIPT) commits to H = SHA256(gamma) and the spend reveals gamma."""
    return tagged_hash("QOP/wallet/sgate", seed)


def gate_script(h, script):
    """and_v(v:sha256(H),SCRIPT) as a tapscript: SIZE <32> EQUALVERIFY SHA256 <H> EQUALVERIFY, then SCRIPT (39 bytes before SCRIPT)."""
    assert len(h) == 32
    return bytes([0x82, 0x01, 0x20, 0x88, 0xA8, 0x20]) + h + bytes([0x88]) + script


def multi_a(k, xonly_keys):
    """multi_a(k,KEY...) as a tapscript: <A> CHECKSIG <B> CHECKSIGADD ... <k> NUMEQUAL."""
    sc = bytes([0x20]) + xonly_keys[0] + bytes([0xAC])
    for key in xonly_keys[1:]:
        sc += bytes([0x20]) + key + bytes([0xBA])
    assert 1 <= k <= 16
    return sc + bytes([0x50 + k, 0x9C])


def e_leaf_for(P33, kappa):
    """E leaf hash: content = P || g, g = H_QOP/gate(kappa)[0:16] (spec 3.1)."""
    return leaf_hash(0xE2, P33 + gate_hash(kappa))


def sign_e(sk, c, m, hash_type=0x00, aux=None):
    """Recoverable Schnorr: R even-y, s = k + e*sk, e = H(R_x || ser(c~) || m), c~ = c with the gate replaced by its hash
    (c is the control block as it appears in the witness). aux: 32 bytes of fresh randomness for the nonce, as BIP 340's
    aux_rand; the founding sweep of a restore signs with it so that two devices building the same transaction in the same
    block produce different bytes (bip/qop-wallet.md section 1). Without it the nonce is deterministic, as for the vectors."""
    c = e_control(c)[0]
    k = int.from_bytes(tagged_hash("QOPref/nonce", sk.to_bytes(32, "big") + ser(c) + m) if aux is None
                       else tagged_hash("QOPref/nonceaux", sk.to_bytes(32, "big") + ser(c) + m + aux), "big") % N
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


def cert_material(seed, c, h):
    """The certificate key at the last position j = 2^h - 1 (wallet spec section 1, dated chain secrets, kind 1)."""
    j = (1 << h) - 1
    return _dated_mat(wallet_dated_secrets(seed, h, j, 1), tagged_hash("QOP/seed", c[1:] + _be32(j))[:16])


def wallet_dated_secrets(s, h, j, kind, *idx):
    """x_i = H_QOP/wallet/dated(s || byte(h) || be32(j) || byte(kind) || be32(idx)... || byte(i))[0:16]."""
    pre = s + bytes([h]) + _be32(j) + bytes([kind]) + b"".join(_be32(x) for x in idx)
    return [tagged_hash("QOP/wallet/dated", pre + bytes([i]))[:16] for i in range(16)]


def _dated_mat(secrets, ps):
    """Chains, tips and key of one dated key; the chain step is the ordinary one (spec 3.2)."""
    tips = b""
    sha = hashlib.sha256
    for i in range(16):
        t = secrets[i]
        for u in range(255):
            t = sha(ps + struct.pack(">HH", i, u) + t).digest()[:16]
        tips += t
    return {"ps": ps, "secrets": secrets, "tips": tips, "K": tagged_hash("QOP/key", ps + tips)}


def tree_build(seed, c, h, cert=False):
    """All levels of the tree for 2^h keys. levels[0] = leaf hashes, levels[h] = [r_top]. cert: the last position holds
    the certificate key of the dated form (leaf tag QOP/certleaf)."""
    pt = w_pt(c)
    level = [tagged_hash("QOP/leaf", pt + _be32(j) + w_material(seed, c, j)["K"])[:16]
             for j in range((1 << h) - 1 if cert else 1 << h)]
    if cert:
        level.append(tagged_hash("QOP/certleaf", pt + _be32((1 << h) - 1) + cert_material(seed, c, h)["K"])[:16])
    levels = [level]
    for l in range(1, h + 1):
        prev = levels[-1]
        levels.append([tagged_hash("QOP/node", pt + bytes([l]) + _be32(p) + prev[2 * p] + prev[2 * p + 1])[:16]
                       for p in range(len(prev) // 2)])
    return levels


def tree_content(seed, c, h, cert=False):
    return tagged_hash("QOP/tree", w_pt(c) + bytes([h]) + tree_build(seed, c, h, cert)[h][0])


def tree_path(seed, c, h, j, cert=False):
    """path = be32(j) || N_1 .. N_h for position j."""
    levels = tree_build(seed, c, h, cert)
    out = _be32(j)
    for l in range(1, h + 1):
        out += levels[l - 1][(j >> (l - 1)) ^ 1]
    return out


def sign_w(seed, c, m, hash_type=0x00, j=None, nth_valid=0):
    """Returns the signature item (266 or 267 bytes). nth_valid=0 is the smallest valid ctr."""
    return sign_with_mat(w_material(seed, c, j), m, hash_type, nth_valid)


# Honest-signer audit: every one-time key may release one (message, counter) pair, and the identical pair again. Anything else is
# recorded in VIOLATIONS; the generators and tests print it and fail on it.
SIGNED = {}
VIOLATIONS = []


def _report_violations():
    import sys
    for v in VIOLATIONS:
        print("FAIL signer audit: " + v, file=sys.stderr)


import atexit  # noqa: E402
atexit.register(_report_violations)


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
    prior = SIGNED.setdefault(mat["K"], (m, ctr))
    if prior != (m, ctr):
        import traceback
        where = ",".join("%s:%d" % (f.filename.rsplit("/", 1)[-1], f.lineno) for f in traceback.extract_stack()[:-1] if "qop_sign" not in f.filename)
        VIOLATIONS.append(where + " key %s signed (msg %s, ctr %d) after (msg %s, ctr %d)" % (mat["K"].hex()[:12], m.hex()[:12], ctr, prior[0].hex()[:12], prior[1]))
    sig = rho + cb
    for i in range(16):
        t = mat["secrets"][i]
        for jj in range(a[i]):
            t = _F(ps, i, jj, t)
        sig += t
    return sig + (bytes([hash_type]) if hash_type else b"")


# ---- addresses

class Address:
    """Default [E, W]. h>=1: tree-form W with 2^h keys (the last one the certificate key). h=0 builds a single-key W, which no
    longer spends (the single form is gone); it exists to make the failing vectors."""

    def __init__(self, sk, seed, h=1, cert=True, cert_nth=0, era_nth=0):
        self.sk, self.seed, self.h = sk, seed, h
        self.cert_nth, self.era_nth = cert_nth, era_nth       # counters of the certificate and era signatures (0 = smallest; test vectors only)
        self.cert = bool(h) and cert          # trees keep the certificate key at their last position
        self.kappa = wallet_gate(seed)
        self.e_leaf = e_leaf_for(e_pubkey(sk), self.kappa)
        self.c_w = bytes([0xE5]) + self.e_leaf
        if not h:
            w_content = w_material(seed, self.c_w)["K"]
        else:
            w_content = tree_content(seed, self.c_w, h, self.cert)
        self.w_leaf = leaf_hash(0xE4, w_content)
        self.c_e = bytes([0xE3]) + self.kappa + self.w_leaf[:16]       # pair form
        self.q = branch_hash(self.e_leaf, sib_hash(self.w_leaf[:16]))
        self.spk = b"\x53\x20" + self.q

    def e_witness(self, m, hash_type=0x00):
        return [sign_e(self.sk, self.c_e, m, hash_type), self.c_e]

    def w_witness(self, m, hash_type=0x00, j=0, nth_valid=0):
        if not self.h:
            return [sign_w(self.seed, self.c_w, m, hash_type, None, nth_valid), self.c_w]
        return [sign_w(self.seed, self.c_w, m, hash_type, j, nth_valid),
                tree_path(self.seed, self.c_w, self.h, j, self.cert), self.c_w]

    def dated(self):
        """The dated-form signer of this address's certificate position (spec 3.2.1)."""
        if getattr(self, "_dated", None) is None:
            assert self.cert
            self._dated = DatedKeys(self.seed, self.c_w, self.h, self.cert_nth, self.era_nth)
        return self._dated

    def dated_witness(self, m, e, i, hash_type=0x00, coin_heights=None, b0=0):
        return self.dated().witness(m, e, i, hash_type, coin_heights, b0) + [self.c_w]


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


# ---- the dated form (spec 3.2.1): certificate, binder of era keys, calendar of day keys

def _tree_levels(tw, leaves):
    levels = [leaves]
    l = 1
    while len(levels[-1]) > 1:
        prev = levels[-1]
        levels.append([tagged_hash("QOP/node", tw + bytes([l]) + _be32(p) + prev[2 * p] + prev[2 * p + 1])[:16]
                       for p in range(len(prev) // 2)])
        l += 1
    return levels


def _path_of(levels, x):
    out = _be32(x)
    for l in range(1, len(levels)):
        out += levels[l - 1][(x >> (l - 1)) ^ 1]
    return out


def _era_leaf(args):
    s, h, j, pt, e = args
    pb = dseed(pt, j, 1)
    K = _dated_mat(wallet_dated_secrets(s, h, j, 2, e), dseed(pt, j, 3, e))["K"]
    return tagged_hash("QOP/leaf", pb + _be32(e) + K)[:16]


def _day_leaf(args):
    s, h, j, pt, e, i = args
    pd = dseed(pt, j, 2, e)
    K = _dated_mat(wallet_dated_secrets(s, h, j, 3, e, i), dseed(pt, j, 4, e, i))["K"]
    return tagged_hash("QOP/leaf", pd + _be32(i) + K)[:16]


def _pmap(fn, args):
    """Map over many keys with a few processes (QOP_DATED_PROCS, default 3)."""
    n = int(os.environ.get("QOP_DATED_PROCS", "3"))
    if n <= 1:
        return [fn(a) for a in args]
    with Pool(n) as pool:
        return pool.map(fn, args, chunksize=64)


def _cache_dir():
    d = os.environ.get("QOP_DATED_CACHE") or os.path.join(tempfile.gettempdir(), "qop_dated_cache")
    os.makedirs(d, exist_ok=True)
    return d


class DatedKeys:
    """Signer for the dated form at the certificate position j = 2^h - 1 of one wallet W tree (control block c).

    The binder (2^14 era keys) and each calendar (2^14 day keys) are built on first use, about 67 million chain steps
    each, and cached on disk. The certificate and era keys sign their one fixed message; day (e, i) signs a transaction."""

    def __init__(self, seed, c, h, cert_nth=0, era_nth=0):
        self.seed, self.c, self.h = seed, c, h
        self.cert_nth, self.era_nth = cert_nth, era_nth
        self.j = (1 << h) - 1
        self.pt = tagged_hash("QOP/seed", c[1:])[:16]
        self.pb = dseed(self.pt, self.j, 1)
        self.cert = cert_material(seed, c, h)
        self._binder = None
        self._cal = {}
        self._csig = None
        self._esig = {}

    def _cached(self, name, build):
        key = hashlib.sha256(self.seed + self.c + bytes([self.h]) + name.encode()).hexdigest()[:24]
        path = os.path.join(_cache_dir(), key + ".pkl")
        if os.path.exists(path):
            with open(path, "rb") as f:
                return pickle.load(f)
        v = build()
        with open(path + ".tmp", "wb") as f:
            pickle.dump(v, f)
        os.replace(path + ".tmp", path)
        return v

    def binder(self):
        if self._binder is None:
            self._binder = self._cached("binder", lambda: _tree_levels(self.pb, _pmap(
                _era_leaf, [(self.seed, self.h, self.j, self.pt, e) for e in range(1 << DATED_H)])))
        return self._binder

    def calendar(self, e):
        if e not in self._cal:
            self._cal[e] = self._cached("calendar%d" % e, lambda: _tree_levels(dseed(self.pt, self.j, 2, e), _pmap(
                _day_leaf, [(self.seed, self.h, self.j, self.pt, e, i) for i in range(1 << DATED_H)])))
        return self._cal[e]

    def cert_sig(self):
        if self._csig is None:
            self._csig = sign_with_mat(self.cert, tagged_hash("QOP/cert", self.pb + self.binder()[-1][0]), 0x00, self.cert_nth)
        return self._csig

    def era_sig(self, e):
        if e not in self._esig:
            m = tagged_hash("QOP/era", dseed(self.pt, self.j, 2, e) + self.calendar(e)[-1][0])
            mat = _dated_mat(wallet_dated_secrets(self.seed, self.h, self.j, 2, e), dseed(self.pt, self.j, 3, e))
            self._esig[e] = sign_with_mat(mat, m, 0x00, self.era_nth)
        return self._esig[e]

    def day_mat(self, e, i):
        return _dated_mat(wallet_dated_secrets(self.seed, self.h, self.j, 3, e, i), dseed(self.pt, self.j, 4, e, i))

    def witness(self, m, e, i, hash_type=0x00, coin_heights=None, b0=0):
        """[sig, dpath, esig, epath, csig, path] for day (e, i); append the control block. Day (e, i) signs once.
        coin_heights: creation heights of the coins the transaction spends (every coin of this address, followers included);
        day t = e 2^14 + i signs only over coins created at height T - DATED_MATURITY or below, T = b0 + 144 t (spec section 5),
        and refuses before any key is used."""
        if coin_heights is not None:
            newest = b0 + 144 * ((e << DATED_H) | i) - DATED_MATURITY
            if any(h > newest for h in coin_heights):
                raise ValueError("day %d signs only over coins created at height %d or below" % ((e << DATED_H) | i, newest))
        cal, binder = self.calendar(e), self.binder()
        return [sign_with_mat(self.day_mat(e, i), m, hash_type), _path_of(cal, i), self.era_sig(e), _path_of(binder, e),
                self.cert_sig(), tree_path(self.seed, self.c, self.h, self.j, True)]
