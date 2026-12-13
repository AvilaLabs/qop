#!/usr/bin/env python3
"""QOP test helpers for the QOP node (spec bip/qop.md). Honest signers only."""
import hashlib
import struct

from test_framework.crypto.secp256k1 import G, GE
from test_framework.messages import CTransaction, CTxIn, CTxInWitness, CTxOut, ser_string
from test_framework.script import CScript, OP_3, OP_TRUE, TaprootSignatureHash
from test_framework.script_util import script_to_p2wsh_script

ORDER = GE.ORDER
LEAF_E, LEAF_W, LEAF_TS = 0xe2, 0xe4, 0xc0
TXWIDE = 0x04
NB, NL, NS = 16, 16, 2040
OUT_SPK = script_to_p2wsh_script(CScript([OP_TRUE]))


def sha(b):
    return hashlib.sha256(b).digest()


def tagged(tag, data):
    t = sha(tag)
    return sha(t + t + data)


def th(tag, data):
    return int.from_bytes(tagged(tag, data), "big") % ORDER


def leaf_hash(ver, content):
    return tagged(b"TapLeaf", bytes([ver]) + ser_string(content))


def branch(a, b):
    return tagged(b"TapBranch", min(a, b) + max(a, b))


def program_spk(root):
    return CScript([OP_3, root])


def per_input(stack):
    """vB of one input with this witness: 41 non-witness bytes plus the witness (count, items) / 4."""
    w = 1 + sum(len(ser_string(x)) for x in stack)
    return 41 + w / 4


# ---- E: Schnorr with key recovery (spec 3.1) ----
def challenge(rx, m, control):
    return th(b"QOP/challenge", rx + ser_string(control) + m)


def e_pub(x):
    return (x * G).to_bytes_compressed()


def e_sign(x, m, control, hash_type=None):
    k = th(b"QOP test nonce", x.to_bytes(32, "big") + m + control)
    R = k * G
    if not R.y.is_even():
        k = ORDER - k
        R = -R
    e = challenge(R.to_bytes_xonly(), m, control)
    sig = R.to_bytes_xonly() + ((k + e * x) % ORDER).to_bytes(32, "big")
    return sig + (bytes([hash_type]) if hash_type is not None else b"")


# ---- W: one-time key (spec 3.2) ----
def F(ps, i, j, x):
    return sha(ps + struct.pack(">HH", i, j) + x)[:NB]


def digits(ps, rho, m, ctr):
    return tagged(b"QOP/digits", ps + rho + m + ctr.to_bytes(2, "big"))[:NL]


class WKey:
    def __init__(self, seed, sib16=None, suffix=b"", ps=None):
        """Leaf: ps = H(sibs || suffix)[:16], sibs = c[1:] (all siblings), suffix b"" (single) or be32(j) (tree). Opcode single key: ps given directly."""
        self.ps = ps if ps is not None else tagged(b"QOP/seed", sib16 + suffix)[:16]
        self.sk = [tagged(b"QOP test sk", seed + self.ps + bytes([i]))[:NB] for i in range(NL)]
        tips = b""
        for i in range(NL):
            t = self.sk[i]
            for j in range(255):
                t = F(self.ps, i, j, t)
            tips += t
        self.rho = tagged(b"QOP/salt", self.ps + tips)[:8]
        self.key = tagged(b"QOP/key", self.ps + tips)

    def sign(self, m, hash_type=None):
        c = 0
        while sum(digits(self.ps, self.rho, m, c)) != NS:
            c += 1
        d = digits(self.ps, self.rho, m, c)
        out = self.rho + c.to_bytes(2, "big")
        for i in range(NL):
            t = self.sk[i]
            for j in range(d[i]):
                t = F(self.ps, i, j, t)
            out += t
        return out + (bytes([hash_type]) if hash_type is not None else b"")


class WTree:
    """Tree form of a W leaf (spec 3.2): 2^h one-time keys under one 32-byte content."""
    def __init__(self, seed, sib16, h, pt=None, w=16):
        """Leaf: keys from sib16 = c[1:] (all siblings), pt = H(c[1:])[:16]. Opcode (bip/qop-scripts.md section 1): sib16 = pt = pubkey[0:16]. Nodes are w = 16 bytes."""
        self.h = h; self.w = w
        self.pt = pt if pt is not None else tagged(b"QOP/seed", sib16)[:16]
        self.keys = [WKey(seed + j.to_bytes(4, "big"), sib16, j.to_bytes(4, "big")) for j in range(2 ** h)]
        level = [tagged(b"QOP/leaf", self.pt + j.to_bytes(4, "big") + k.key)[:w] for j, k in enumerate(self.keys)]
        self.levels = [level]
        for l in range(1, h + 1):
            prev = self.levels[-1]
            self.levels.append([tagged(b"QOP/node", self.pt + bytes([l]) + p.to_bytes(4, "big") + prev[2 * p] + prev[2 * p + 1])[:w]
                                for p in range(len(prev) // 2)])
        self.content = tagged(b"QOP/tree", self.pt + bytes([h]) + self.levels[h][0])

    def path(self, j):
        return j.to_bytes(4, "big") + b"".join(self.levels[l - 1][(j >> (l - 1)) ^ 1] for l in range(1, self.h + 1))


class Address:
    """Default tree [E, W], both siblings full length. tree_h: None for a single W key, else 2^tree_h keys."""
    def __init__(self, tag, tree_h=None):
        self.x = th(b"QOP test E", tag)
        self.P = e_pub(self.x)
        self.hE = leaf_hash(LEAF_E, self.P)
        self.tree_h = tree_h
        if tree_h:
            self.W = WTree(b"QOP test W " + tag, self.hE, tree_h)
            self.w_content = self.W.content
        else:
            self.W = WKey(b"QOP test W " + tag, self.hE)
            self.w_content = self.W.key
        self.hW = leaf_hash(LEAF_W, self.w_content)
        self.root = branch(self.hE, self.hW)
        self.spk = program_spk(self.root)
        self.e_ctrl = bytes([LEAF_E | 1]) + self.hW
        self.w_ctrl = bytes([LEAF_W | 1]) + self.hE

    def e_witness(self, m, hash_type=None):
        return [e_sign(self.x, m, self.e_ctrl, hash_type), self.e_ctrl]

    def w_witness(self, m, hash_type=None, j=0):
        if self.tree_h:
            return [self.W.keys[j].sign(m, hash_type), self.W.path(j), self.w_ctrl]
        return [self.W.sign(m, hash_type), self.w_ctrl]


# ---- messages ----
def keypath_msg(tx, spent, i, hash_type=0):
    return TaprootSignatureHash(tx, spent, hash_type, i, scriptpath=False)


def txwide_msg(tx, spent):
    """Spec 4."""
    ann = b""
    for k in range(len(tx.vin)):
        st = tx.wit.vtxinwit[k].scriptWitness.stack if k < len(tx.wit.vtxinwit) else []
        spk = bytes(spent[k].scriptPubKey)
        if len(spk) == 34 and spk[0] in (0x51, 0x53) and spk[1] == 32 and len(st) >= 2 and len(st[-1]) > 0 and st[-1][0] == 0x50:
            ann += b"\x01" + sha(ser_string(st[-1]))
        else:
            ann += b"\x00"
    body = (struct.pack("<i", tx.version) + struct.pack("<I", tx.nLockTime)
            + sha(b"".join(i.prevout.serialize() for i in tx.vin))
            + sha(b"".join(struct.pack("<q", o.nValue) for o in spent))
            + sha(b"".join(ser_string(bytes(o.scriptPubKey)) for o in spent))
            + sha(b"".join(struct.pack("<I", i.nSequence) for i in tx.vin))
            + sha(b"".join(o.serialize() for o in tx.vout))
            + sha(ann))
    return tagged(b"QOP/txwide", body)


def new_tx(coins, fee, out_spk=OUT_SPK):
    tx = CTransaction()
    tx.version = 2
    tx.vin = [CTxIn(c[0], nSequence=0xfffffffd) for c in coins]
    tx.vout = [CTxOut(sum(c[1].nValue for c in coins) - fee, out_spk)]
    tx.wit.vtxinwit = [CTxInWitness() for _ in coins]
    return tx


# ---- OP_CHECKSIGQOP keys (bip/qop-scripts.md section 1) ----
OP_CHECKSIGQOP = 0xbb


class ScriptKey:
    """48-byte pubkey pt || C (bip/qop-scripts.md section 1). tree_h None: single key, C = K. Else a tree with 16-byte nodes, C = content."""
    def __init__(self, tag, tree_h=None):
        self.pt = tagged(b"QOP test script pt", tag)[:16]
        self.tree_h = tree_h
        if tree_h:
            self.W = WTree(b"QOP test script key " + tag, self.pt, tree_h, pt=self.pt)
            self.pub = self.pt + self.W.content
        else:
            self.W = WKey(b"QOP test script key " + tag, ps=self.pt)
            self.pub = self.pt + self.W.key

    def sig_path(self, m, hash_type=None, j=0):
        if self.tree_h:
            return [self.W.keys[j].sign(m, hash_type), self.W.path(j)]
        return [self.W.sign(m, hash_type), b""]


class SparseScriptKey:
    """Opcode tree key of height h with one real key at position j and random 16-byte siblings (the owner may build
    any tree; this one exists to test the longest paths without generating 2^h keys)."""
    def __init__(self, tag, h, j):
        self.pt = tagged(b"QOP test sparse pt", tag)[:16]
        self.h, self.j = h, j
        jb = j.to_bytes(4, "big")
        self.key = WKey(b"QOP test sparse key " + tag, self.pt, jb)
        self.sibs = [tagged(b"QOP test sparse sib", tag + bytes([l]))[:16] for l in range(1, h + 1)]
        r = tagged(b"QOP/leaf", self.pt + jb + self.key.key)[:16]
        for l in range(1, h + 1):
            s = self.sibs[l - 1]
            left, right = (r, s) if ((j >> (l - 1)) & 1) == 0 else (s, r)
            r = tagged(b"QOP/node", self.pt + bytes([l]) + (j >> l).to_bytes(4, "big") + left + right)[:16]
        self.pub = self.pt + tagged(b"QOP/tree", self.pt + bytes([h]) + r)

    def sig_path(self, m, hash_type=None):
        return [self.key.sign(m, hash_type), self.j.to_bytes(4, "big") + b"".join(self.sibs)]


def w_recover_key(sig266, m, ps):
    """Public computation (spec 3.2): the key K a W signature recovers to. Used to show what an observer learns."""
    rho, ctr, chains = sig266[:8], int.from_bytes(sig266[8:10], "big"), sig266[10:10 + NB * NL]
    d = digits(ps, rho, m, ctr)
    assert sum(d) == NS
    tips = b""
    for i in range(NL):
        t = chains[i * NB:(i + 1) * NB]
        for j in range(d[i], 255):
            t = F(ps, i, j, t)
        tips += t
    return tagged(b"QOP/key", ps + tips)


class SparseWTree:
    """Tree form of a W leaf of height h (spec 3.2) with one real key at position j and 16-byte siblings derived from the seed
    (the owner may build any tree; this one exists to test the longest paths without generating 2^h keys).
    sib16 is the WHOLE sibling list c[1:] of the control block, so the address tree must be built first."""
    def __init__(self, seed, sib16, h, j):
        self.h, self.j = h, j
        self.pt = tagged(b"QOP/seed", sib16)[:16]
        jb = j.to_bytes(4, "big")
        self.key = WKey(seed + jb, sib16, jb)
        self.sibs = [tagged(b"QOP test sparse W sib", seed + bytes([l]))[:16] for l in range(1, h + 1)]
        r = tagged(b"QOP/leaf", self.pt + jb + self.key.key)[:16]
        for l in range(1, h + 1):
            s = self.sibs[l - 1]
            left, right = (r, s) if ((j >> (l - 1)) & 1) == 0 else (s, r)
            r = tagged(b"QOP/node", self.pt + bytes([l]) + (j >> l).to_bytes(4, "big") + left + right)[:16]
        self.content = tagged(b"QOP/tree", self.pt + bytes([h]) + r)

    def path(self):
        return self.j.to_bytes(4, "big") + b"".join(self.sibs)

    def sign(self, m, hash_type=None):
        return self.key.sign(m, hash_type)
