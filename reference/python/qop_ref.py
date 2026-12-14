"""Independent reference validator for the QOP consensus spec (bip/qop.md).

Pure standard library. Written from bip/qop.md and BIPs 340/341/342/143/144 only.
Correctness over speed.
"""
import hashlib
import struct

# ---------------------------------------------------------------- hashing

def sha256(b):
    return hashlib.sha256(b).digest()


_tag_cache = {}


def tagged_hash(tag, data):
    """BIP 340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || data)."""
    t = _tag_cache.get(tag)
    if t is None:
        t = _tag_cache[tag] = sha256(tag.encode())
    return sha256(t + t + data)


def compact_size(n):
    if n < 253:
        return bytes([n])
    if n < 0x10000:
        return b"\xfd" + struct.pack("<H", n)
    if n < 0x100000000:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def ser(x):
    """Spec section 0 notation: ser(x) = compact_size(len(x)) || x."""
    return compact_size(len(x)) + x


def read_compact_size(raw, pos):
    b = raw[pos]
    pos += 1
    if b < 253:
        return b, pos
    if b == 253:
        return struct.unpack_from("<H", raw, pos)[0], pos + 2
    if b == 254:
        return struct.unpack_from("<I", raw, pos)[0], pos + 4
    return struct.unpack_from("<Q", raw, pos)[0], pos + 8


# ---------------------------------------------------------------- secp256k1 (affine)

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def pt_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)


def pt_mul(k, pt):
    k %= N
    r = None
    while k:
        if k & 1:
            r = pt_add(r, pt)
        pt = pt_add(pt, pt)
        k >>= 1
    return r


def pt_neg(pt):
    return None if pt is None else (pt[0], (-pt[1]) % P)


def lift_x_even(x):
    """Point with x-coordinate x and even y, or None (BIP 340 lift_x)."""
    if x >= P:
        return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return None
    return (x, y if y % 2 == 0 else P - y)


def compress(pt):
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


# ---------------------------------------------------------------- transactions (BIP 144)

class TxIn:
    def __init__(self, txid, vout, script_sig, sequence):
        self.txid, self.vout, self.script_sig, self.sequence = txid, vout, script_sig, sequence


class TxOut:
    def __init__(self, amount, spk):
        self.amount, self.spk = amount, spk


class Tx:
    def __init__(self, version, inputs, outputs, witnesses, locktime):
        self.version, self.inputs, self.outputs = version, inputs, outputs
        self.witnesses, self.locktime = witnesses, locktime


def parse_tx(raw):
    """BIP 144 parse. Accepts segwit and legacy serialization."""
    pos = 0
    version = struct.unpack_from("<i", raw, pos)[0]
    pos += 4
    segwit = raw[pos] == 0 and raw[pos + 1] == 1
    if segwit:
        pos += 2
    n_in, pos = read_compact_size(raw, pos)
    inputs = []
    for _ in range(n_in):
        txid = raw[pos:pos + 32]
        vout = struct.unpack_from("<I", raw, pos + 32)[0]
        pos += 36
        ln, pos = read_compact_size(raw, pos)
        ss = raw[pos:pos + ln]
        pos += ln
        seq = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
        inputs.append(TxIn(txid, vout, ss, seq))
    n_out, pos = read_compact_size(raw, pos)
    outputs = []
    for _ in range(n_out):
        amt = struct.unpack_from("<q", raw, pos)[0]
        pos += 8
        ln, pos = read_compact_size(raw, pos)
        outputs.append(TxOut(amt, raw[pos:pos + ln]))
        pos += ln
    witnesses = []
    if segwit:
        for _ in range(n_in):
            cnt, pos = read_compact_size(raw, pos)
            items = []
            for _ in range(cnt):
                ln, pos = read_compact_size(raw, pos)
                items.append(raw[pos:pos + ln])
                pos += ln
            witnesses.append(items)
    else:
        witnesses = [[] for _ in range(n_in)]
    locktime = struct.unpack_from("<I", raw, pos)[0]
    pos += 4
    if pos != len(raw):
        raise ValueError("trailing bytes")
    return Tx(version, inputs, outputs, witnesses, locktime)


def serialize_tx(tx, witness=True):
    out = struct.pack("<i", tx.version)
    use_wit = witness and any(tx.witnesses)
    if use_wit:
        out += b"\x00\x01"
    out += compact_size(len(tx.inputs))
    for i in tx.inputs:
        out += i.txid + struct.pack("<I", i.vout) + ser(i.script_sig) + struct.pack("<I", i.sequence)
    out += compact_size(len(tx.outputs))
    for o in tx.outputs:
        out += struct.pack("<q", o.amount) + ser(o.spk)
    if use_wit:
        for w in tx.witnesses:
            out += compact_size(len(w)) + b"".join(ser(x) for x in w)
    return out + struct.pack("<I", tx.locktime)


# ---------------------------------------------------------------- BIP 341 pieces

class Fail(Exception):
    pass


def is_v(spk, version_byte):
    """True for a witness program of the given version with a 32-byte program."""
    return len(spk) == 34 and spk[0] == version_byte and spk[1] == 0x20


def split_annex(stack):
    """Spec section 2 step 1 / BIP 341: returns (stack_without_annex, annex or None)."""
    if len(stack) >= 2 and len(stack[-1]) > 0 and stack[-1][0] == 0x50:
        return stack[:-1], stack[-1]
    return stack, None


def _out_ser(o):
    return struct.pack("<q", o.amount) + ser(o.spk)


def sha_prevouts(tx):
    return sha256(b"".join(i.txid + struct.pack("<I", i.vout) for i in tx.inputs))


def sha_amounts(spent):
    return sha256(b"".join(struct.pack("<q", a) for a, _ in spent))


def sha_scriptpubkeys(spent):
    return sha256(b"".join(ser(s) for _, s in spent))


def sha_sequences(tx):
    return sha256(b"".join(struct.pack("<I", i.sequence) for i in tx.inputs))


def sha_outputs(tx):
    return sha256(b"".join(_out_ser(o) for o in tx.outputs))


def sha_annexes(tx, spent):
    """Spec section 4: sha_annexes."""
    acc = b""
    for j in range(len(tx.inputs)):
        spk = spent[j][1]
        if is_v(spk, 0x51) or is_v(spk, 0x53):
            _, annex = split_annex(tx.witnesses[j])
            if annex is not None:
                acc += b"\x01" + sha256(ser(annex))
                continue
        acc += b"\x00"
    return sha256(acc)


def txwide_message(tx, spent):
    """Spec section 4: transaction-wide message (hash type 0x04)."""
    data = (struct.pack("<I", tx.version & 0xFFFFFFFF) + struct.pack("<I", tx.locktime)
            + sha_prevouts(tx) + sha_amounts(spent) + sha_scriptpubkeys(spent)
            + sha_sequences(tx) + sha_outputs(tx) + sha_annexes(tx, spent))
    return tagged_hash("QOP/txwide", data)


VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)


def bip341_sighash(tx, spent, idx, hash_type, annex, tapleaf=None):
    """BIP 341 signature message, epoch 0, tag TapSighash (spec 3.1 / 3.2).

    tapleaf None: ext_flag 0 (key-path message). tapleaf given: BIP 342 message, ext_flag 1,
    key_version 0, no OP_CODESEPARATOR (spec 3.3)."""
    if hash_type not in VALID_HASH_TYPES:
        raise Fail("undefined hash type 0x%02x" % hash_type)
    out_type = 1 if hash_type == 0 else hash_type & 3
    acp = bool(hash_type & 0x80)
    if out_type == 3 and idx >= len(tx.outputs):
        raise Fail("SIGHASH_SINGLE without matching output")
    msg = bytes([hash_type]) + struct.pack("<I", tx.version & 0xFFFFFFFF) + struct.pack("<I", tx.locktime)
    if not acp:
        msg += sha_prevouts(tx) + sha_amounts(spent) + sha_scriptpubkeys(spent) + sha_sequences(tx)
    if out_type not in (2, 3):
        msg += sha_outputs(tx)
    ext = 0 if tapleaf is None else 1
    msg += bytes([(ext << 1) + (1 if annex is not None else 0)])  # spend_type
    if acp:
        i = tx.inputs[idx]
        msg += i.txid + struct.pack("<I", i.vout) + struct.pack("<q", spent[idx][0]) \
            + ser(spent[idx][1]) + struct.pack("<I", i.sequence)
    else:
        msg += struct.pack("<I", idx)
    if annex is not None:
        msg += sha256(ser(annex))
    if out_type == 3:
        msg += sha256(_out_ser(tx.outputs[idx]))
    if tapleaf is not None:
        msg += tapleaf + b"\x00" + struct.pack("<I", 0xFFFFFFFF)
    return tagged_hash("TapSighash", b"\x00" + msg)


def message_for(tx, spent, idx, hash_type, annex):
    """Spec 3.1/3.2 'Message m'."""
    if hash_type == 0x04:
        return txwide_message(tx, spent)
    return bip341_sighash(tx, spent, idx, hash_type, annex)


# ---------------------------------------------------------------- tree

def leaf_hash(v, content):
    """Spec section 1: leaf hash."""
    return tagged_hash("TapLeaf", bytes([v]) + ser(content))


def branch_hash(a, b):
    """Spec section 1: branch hash."""
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


# ---------------------------------------------------------------- leaf 0xe2 (E)

def split_sig(sig, lens):
    """Return (sig_body, hash_type) for body length lens, or raise Fail. Spec 3.1/3.2 Stack."""
    if len(sig) == lens:
        return sig, 0x00
    if len(sig) == lens + 1:
        if sig[-1] == 0x00:
            raise Fail("65-byte-form signature with hash type 0x00")
        return sig[:-1], sig[-1]
    raise Fail("bad signature length %d" % len(sig))


def gate_hash(kappa):
    """Spec 3.1: g = H_QOP/gate(kappa)[0:16]."""
    return tagged_hash("QOP/gate", kappa)[:16]


def sib_hash(x16):
    """Spec section 2 step 5: H_QOP/sib of a 16-byte value, the node a W leaf enters the tree through."""
    return tagged_hash("QOP/sib", x16)


def e_control(c):
    """Spec 3.1 control block of an E leaf: returns (c_tilde, g, path nodes). Pair form (33 bytes) or tree form
    (17 + 32d, 0 <= d <= 127); anything else fails."""
    if len(c) == 33:
        nodes = [sib_hash(c[17:33])]
    elif len(c) >= 17 and (len(c) - 17) % 32 == 0 and (len(c) - 17) // 32 <= 127:
        nodes = [c[o:o + 32] for o in range(17, len(c), 32)]
    else:
        raise Fail("control block bad length")
    g = gate_hash(c[1:17])
    return c[:1] + g + c[17:], g, nodes


def leaf_e(stack, c, tx, spent, idx, annex):
    """Spec 3.1. Returns (content, hash_type)."""
    if len(stack) != 1:
        raise Fail("E needs exactly one stack item")
    ct, g, _ = e_control(c)
    body, ht = split_sig(stack[0], 64)
    m = message_for(tx, spent, idx, ht, annex)
    R = lift_x_even(int.from_bytes(body[0:32], "big"))
    if R is None:
        raise Fail("R_x not on curve")
    s = int.from_bytes(body[32:64], "big")
    if s >= N:
        raise Fail("s >= n")
    e = int.from_bytes(tagged_hash("QOP/challenge", body[0:32] + ser(ct) + m), "big") % N
    if e == 0:
        raise Fail("e = 0")
    Pt = pt_mul(pow(e, -1, N), pt_add(pt_mul(s, G), pt_neg(R)))
    if Pt is None:
        raise Fail("recovered key is infinity")
    return compress(Pt) + g, ht


# ---------------------------------------------------------------- leaf 0xe4 (W)

def be16(x):
    return struct.pack(">H", x)


def chain_F(ps, i, j, x):
    """Spec 3.2: F(i, j, x)."""
    return sha256(ps + be16(i) + be16(j) + x)[:16]


def be32(x):
    return struct.pack(">I", x)


def parse_path(path, nl=16):
    """Spec 3.2 tree form: path = be32(j) || N_1 || ... || N_h, 1 <= h <= 24, j < 2^h.

    Nodes are nl bytes (16 in 3.2, 32 in qop-scripts.md section 1). Returns (j, [N_1..N_h])."""
    if len(path) < 4 + nl or (len(path) - 4) % nl != 0:
        raise Fail("bad path length")
    h = (len(path) - 4) // nl
    if h > 24:
        raise Fail("path height > 24")
    j = int.from_bytes(path[0:4], "big")
    if j >= 1 << h:
        raise Fail("path index >= 2^h")
    return j, [path[4 + nl * i:4 + nl * (i + 1)] for i in range(h)]


def tree_content(pt, j, K, nodes, cut=16):
    """Spec 3.2 tree form content. cut=16 truncates leaf and nodes (3.2); cut=32 does not (qop-scripts.md section 1)."""
    r = tagged_hash("QOP/leaf", pt + be32(j) + K)[:cut]
    for l in range(1, len(nodes) + 1):
        n = nodes[l - 1]
        left, right = (r, n) if (j >> (l - 1)) & 1 == 0 else (n, r)
        r = tagged_hash("QOP/node", pt + bytes([l]) + be32(j >> l) + left + right)[:cut]
    return tagged_hash("QOP/tree", pt + bytes([len(nodes)]) + r)


def w_recover_key(body, m, ps):
    """Spec 3.2 digits, chains and salt check for the 266-byte body. Returns K or raises Fail."""
    rho, ctr = body[0:8], body[8:10]
    sigma = [body[10 + 16 * i:26 + 16 * i] for i in range(16)]
    d = tagged_hash("QOP/digits", ps + rho + m + ctr)
    a = list(d[:16])
    if sum(a) != 2040:
        raise Fail("digit sum != 2040")
    tips = b""
    for i in range(16):
        t = sigma[i]
        for jj in range(a[i], 255):
            t = chain_F(ps, i, jj, t)
        tips += t
    if rho != tagged_hash("QOP/salt", ps + tips)[:8]:
        raise Fail("salt mismatch")
    return tagged_hash("QOP/key", ps + tips)


DATED_H = 14        # height of the binder and of each calendar (spec 3.2.1)


def up_walk(tw, x, r, nodes):
    """Spec 3.2.1 Up(tw, x, r, nodes): the tree-form walk with tweak tw in place of pt."""
    for l in range(1, len(nodes) + 1):
        n = nodes[l - 1]
        left, right = (r, n) if (x >> (l - 1)) & 1 == 0 else (n, r)
        r = tagged_hash("QOP/node", tw + bytes([l]) + be32(x >> l) + left + right)[:16]
    return r


def dseed(pt, j, kind, *idx):
    """Spec 3.2.1 seeds and tweaks: H_QOP/dseed(pt || be32(j) || byte(kind) [|| be32(e) [|| be32(i)]])[0:16]."""
    return tagged_hash("QOP/dseed", pt + be32(j) + bytes([kind]) + b"".join(be32(x) for x in idx))[:16]


def parse_dpath(p):
    """dpath / epath: be32(x) || 14 nodes of 16 bytes, 228 bytes, x < 2^14."""
    if len(p) != 4 + 16 * DATED_H:
        raise Fail("dated path length")
    x = int.from_bytes(p[:4], "big")
    if x >= 1 << DATED_H:
        raise Fail("dated path index >= 2^14")
    return x, [p[4 + 16 * k:20 + 16 * k] for k in range(DATED_H)]


def dated_walk(stack, c, tx, spent, idx, annex):
    """Spec 3.2.1. stack = [sig, dpath, esig, epath, csig, path]. Returns (content, hash_type, day, checks), checks being the
    three (public seed, message, signature body) triples the chain recovered keys from, day signature first."""
    sig, dpath, esig, epath, csig, path = stack
    j, nodes = parse_path(path)
    i, dn = parse_dpath(dpath)
    e, bn = parse_dpath(epath)
    if len(esig) != 266 or len(csig) != 266:
        raise Fail("dated era or certificate signature length")
    body, ht = split_sig(sig, 266)
    if len(c) < 33:
        raise Fail("W with m = 0")
    pt = tagged_hash("QOP/seed", c[1:])[:16]
    m = message_for(tx, spent, idx, ht, annex)
    pk, pd, pe, pb = dseed(pt, j, 4, e, i), dseed(pt, j, 2, e), dseed(pt, j, 3, e), dseed(pt, j, 1)
    pc = tagged_hash("QOP/seed", c[1:] + be32(j))[:16]
    Kd = w_recover_key(body, m, pk)
    rd = up_walk(pd, i, tagged_hash("QOP/leaf", pd + be32(i) + Kd)[:16], dn)
    em = tagged_hash("QOP/era", pd + rd)
    Ke = w_recover_key(esig, em, pe)
    rb = up_walk(pb, e, tagged_hash("QOP/leaf", pb + be32(e) + Ke)[:16], bn)
    cm = tagged_hash("QOP/cert", pb + rb)
    Kc = w_recover_key(csig, cm, pc)
    r = up_walk(pt, j, tagged_hash("QOP/certleaf", pt + be32(j) + Kc)[:16], nodes)
    return (tagged_hash("QOP/tree", pt + bytes([len(nodes)]) + r), ht, (e << DATED_H) | i,
            [(pk, m, body), (pe, em, esig), (pc, cm, csig)])


def leaf_w_dated(stack, c, tx, spent, idx, annex):
    content, ht, day, _ = dated_walk(stack, c, tx, spent, idx, annex)
    return content, ht, day


def leaf_w(stack, c, tx, spent, idx, annex):
    """Spec 3.2. Tree form [sig, path] or dated form (six items); the single form is gone. Returns (content, hash_type, day);
    day is None except for the dated form."""
    if len(stack) == 6:
        return leaf_w_dated(stack, c, tx, spent, idx, annex)
    if len(stack) != 2:
        raise Fail("W needs two or six stack items")
    path = stack[1]  # ambiguity: stack order, see AMBIGUITIES.md
    j, nodes = parse_path(path)
    body, ht = split_sig(stack[0], 266)
    if len(c) < 33:
        raise Fail("W with m = 0")
    pt = tagged_hash("QOP/seed", c[1:])[:16]
    ps = tagged_hash("QOP/seed", c[1:] + be32(j))[:16]
    m = message_for(tx, spent, idx, ht, annex)
    K = w_recover_key(body, m, ps)
    return tree_content(pt, j, K, nodes), ht, None


# ---------------------------------------------------------------- tapscript (spec 3.3, qop-scripts.md section 1)

def bip340_verify(pub, sig, m):
    """BIP 340 verification of a 64-byte sig over a 32-byte message m."""
    Pt = lift_x_even(int.from_bytes(pub, "big"))
    r = int.from_bytes(sig[0:32], "big")
    s = int.from_bytes(sig[32:64], "big")
    if Pt is None or r >= P or s >= N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig[0:32] + pub + m), "big") % N
    R = pt_add(pt_mul(s, G), pt_mul((-e) % N, Pt))
    return R is not None and R[1] % 2 == 0 and R[0] == r


def is_op_success(op):
    """BIP 342 OP_SUCCESSx set. 0xbb is excluded by the caller when part 2 (QOP scripts) is active (bip/qop-scripts.md section 1)."""
    return (op == 80 or op == 98 or 126 <= op <= 129 or 131 <= op <= 134 or 137 <= op <= 138
            or 141 <= op <= 142 or 149 <= op <= 153 or 187 <= op <= 254)


def script_ops(script):
    """Yield (opcode, pushed_data or None). Raises Fail on a truncated push."""
    pos = 0
    while pos < len(script):
        op = script[pos]
        pos += 1
        data = None
        n = None
        if op == 0:
            data = b""
        elif op <= 0x4B:
            n = op
        elif op in (0x4C, 0x4D, 0x4E):
            w = {0x4C: 1, 0x4D: 2, 0x4E: 4}[op]
            if pos + w > len(script):
                raise Fail("truncated push length")
            n = int.from_bytes(script[pos:pos + w], "little")
            pos += w
        else:
            n = None
        if n is not None:
            if pos + n > len(script):
                raise Fail("truncated push")
            data = script[pos:pos + n]
            pos += n
        yield op, data


def script_num(b):
    """CScriptNum decode (max 4 bytes, minimal encoding not required by consensus)."""
    if len(b) > 4:
        raise Fail("number longer than 4 bytes")
    if not b:
        return 0
    v = int.from_bytes(b, "little")
    if b[-1] & 0x80:
        return -(v & ~(0x80 << (8 * (len(b) - 1))))
    return v


def script_num_ser(n):
    if n == 0:
        return b""
    neg, a = n < 0, abs(n)
    out = bytearray()
    while a:
        out.append(a & 0xFF)
        a >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def is_true(b):
    for i, x in enumerate(b):
        if x != 0:
            return not (i == len(b) - 1 and x == 0x80)
    return False


def witness_size(items):
    return len(compact_size(len(items))) + sum(len(ser(x)) for x in items)


def checksig_qop(stack, budget, tx, spent, idx, annex, tapleaf):
    """bip/qop-scripts.md section 1. stack: sig path pubkey (top). Returns the new budget; replaces the 3 items."""
    if len(stack) < 3:
        raise Fail("OP_CHECKSIGQOP needs three items")
    sig, path, pub = stack[-3], stack[-2], stack[-1]
    if len(pub) != 48:
        raise Fail("OP_CHECKSIGQOP pubkey not 48 bytes")
    del stack[-3:]
    if len(sig) == 0:
        if len(path) != 0:
            raise Fail("OP_CHECKSIGQOP empty signature with a non-empty path")
        stack.append(b"")
        return budget
    budget -= 315 + len(path) // 4
    if budget < 0:
        raise Fail("validation weight budget exceeded")
    body, ht = split_sig(sig, 266)
    if ht == 0x04:
        raise Fail("hash type 0x04 not allowed in OP_CHECKSIGQOP")
    m = bip341_sighash(tx, spent, idx, ht, annex, tapleaf)
    pt, C = pub[0:16], pub[16:48]
    if len(path) == 0:
        K = w_recover_key(body, m, pt)
        if K != C:
            raise Fail("OP_CHECKSIGQOP key mismatch")
    else:
        j, nodes = parse_path(path)
        ps = tagged_hash("QOP/seed", pt + be32(j))[:16]
        K = w_recover_key(body, m, ps)
        if tree_content(pt, j, K, nodes) != C:
            raise Fail("OP_CHECKSIGQOP tree key mismatch")
    stack.append(b"\x01")
    return budget


def run_tapscript(script, init_stack, witness, tx, spent, idx, annex, tapleaf, scripts=True):
    """BIP 342 subset for a version 3 0xc0 leaf. Raises Fail; returns on success.

    Supported: pushes, OP_1..OP_16, OP_IF/OP_NOTIF/OP_ELSE/OP_ENDIF (minimal arguments), OP_VERIFY, OP_TOALTSTACK, OP_FROMALTSTACK, OP_2DUP, OP_DUP,
    OP_ADD, OP_NUMEQUAL, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGQOP. Anything else fails
    with "unsupported opcode". scripts=False is part 1 only: 0xbb is then OP_SUCCESS187 like any other."""
    for op, _ in script_ops(script):          # OP_SUCCESS pre-scan, in order
        if is_op_success(op) and (op != 0xBB or not scripts):
            return
    stack = [bytes(x) for x in init_stack]
    alt = []
    if len(stack) > 1000 or any(len(x) > 520 for x in stack):
        raise Fail("initial stack too large")
    budget = witness_size(witness) + 50
    execs = []                                # OP_IF nesting: True where the branch runs
    for op, data in script_ops(script):
        if data is not None and len(data) > 520:
            raise Fail("push larger than 520 bytes")
        running = all(execs)
        if op in (0x63, 0x64):                # OP_IF, OP_NOTIF (tapscript: the argument must be empty or 0x01)
            v = False
            if running:
                if not stack:
                    raise Fail("OP_IF on empty stack")
                arg = stack.pop()
                if arg not in (b"", b"\x01"):
                    raise Fail("OP_IF argument not minimal")
                v = (arg == b"\x01") != (op == 0x64)
            execs.append(v)
            continue
        if op == 0x67:                        # OP_ELSE
            if not execs:
                raise Fail("OP_ELSE without OP_IF")
            execs[-1] = not execs[-1]
            continue
        if op == 0x68:                        # OP_ENDIF
            if not execs:
                raise Fail("OP_ENDIF without OP_IF")
            execs.pop()
            continue
        if not running:
            continue
        if data is not None:
            stack.append(data)
        elif 0x51 <= op <= 0x60:
            stack.append(script_num_ser(op - 0x50))
        elif op == 0x69:                      # OP_VERIFY
            if not stack:
                raise Fail("OP_VERIFY on empty stack")
            if not is_true(stack.pop()):
                raise Fail("OP_VERIFY false")
        elif op == 0x6B:                      # OP_TOALTSTACK
            if not stack:
                raise Fail("OP_TOALTSTACK on empty stack")
            alt.append(stack.pop())
        elif op == 0x6C:                      # OP_FROMALTSTACK
            if not alt:
                raise Fail("OP_FROMALTSTACK on empty altstack")
            stack.append(alt.pop())
        elif op == 0x6E:                      # OP_2DUP
            if len(stack) < 2:
                raise Fail("OP_2DUP needs two items")
            stack.extend(stack[-2:])
        elif op == 0x76:                      # OP_DUP
            if not stack:
                raise Fail("OP_DUP on empty stack")
            stack.append(stack[-1])
        elif op in (0x93, 0x9C):              # OP_ADD, OP_NUMEQUAL
            if len(stack) < 2:
                raise Fail("arithmetic needs two items")
            b = script_num(stack.pop())
            a = script_num(stack.pop())
            stack.append(script_num_ser(a + b) if op == 0x93 else (b"\x01" if a == b else b""))
        elif op in (0xAC, 0xAD):              # OP_CHECKSIG, OP_CHECKSIGVERIFY
            if len(stack) < 2:
                raise Fail("OP_CHECKSIG needs two items")
            pub, sig = stack.pop(), stack.pop()
            if len(pub) == 0:
                raise Fail("OP_CHECKSIG empty pubkey")
            ok = False
            if len(sig) > 0:
                budget -= 50
                if budget < 0:
                    raise Fail("validation weight budget exceeded")
                if len(pub) == 32:
                    body, ht = split_sig(sig, 64)
                    m = bip341_sighash(tx, spent, idx, ht, annex, tapleaf)
                    if not bip340_verify(pub, body, m):
                        raise Fail("schnorr signature invalid")
                ok = True                     # unknown pubkey types succeed
            if op == 0xAD:
                if not ok:
                    raise Fail("OP_CHECKSIGVERIFY false")
            else:
                stack.append(b"\x01" if ok else b"")
        elif op == 0xBB:
            budget = checksig_qop(stack, budget, tx, spent, idx, annex, tapleaf)
        else:
            raise Fail("unsupported opcode 0x%02x" % op)
        if len(stack) + len(alt) > 1000:
            raise Fail("stack too large")
    if execs:
        raise Fail("unbalanced OP_IF")
    if len(stack) != 1 or not is_true(stack[0]):
        raise Fail("script did not leave a single true item")


# ---------------------------------------------------------------- spending

def check_input(tx, spent, idx, scripts=True):
    """Spec section 2 for one v3 input.

    Returns (status, fact, follower, dated). dated is (day, is_lead) for a dated W spend (spec 3.2.1), else None. fact is "E/W" for an E or W check with hash type 0x04, "open" for a success
    through an unknown leaf version (spec section 5), else None."""
    q = spent[idx][1][2:]
    stack, annex = split_annex(list(tx.witnesses[idx]))
    if len(stack) == 1 and stack[0] == b"\x04":
        return "follower", None, True, None
    if len(stack) < 2:
        raise Fail("fewer than two stack items")
    c = stack[-1]
    if len(c) == 0:
        raise Fail("control block bad length")
    v = c[0] & 0xFE
    if v == 0xE2:
        nodes = e_control(c)[2]
    else:
        if not (len(c) % 32 == 1 and (len(c) - 1) // 32 <= 128):
            raise Fail("control block bad length")
        nodes = [c[off:off + 32] for off in range(1, len(c), 32)]
    if not c[0] & 1:
        raise Fail("control byte low bit clear")
    stack = stack[:-1]
    ht = day = None
    if v == 0xE2:
        content, ht = leaf_e(stack, c, tx, spent, idx, annex)
    elif v == 0xE4:
        content, ht, day = leaf_w(stack, c, tx, spent, idx, annex)
    else:
        content = stack[-1]
    k = lh = leaf_hash(v, content)
    if v == 0xE4:
        k = sib_hash(k[:16])
    for x in nodes:
        k = branch_hash(k, x)
    if k != q:
        raise Fail("commitment mismatch")
    if v == 0xC0:
        run_tapscript(content, stack[:-1], tx.witnesses[idx], tx, spent, idx, annex, lh, scripts)
        return "ok", None, False, None
    if v not in (0xE2, 0xE4):
        return "ok", "open", False, None
    return "ok", ("E/W" if ht == 0x04 else None), False, (None if day is None else (day, ht == 0x04))


DATED_MATURITY = 100   # a dated spend may spend only coins created at least this many blocks below its horizon (spec section 5)


def validate_tx(tx, spent_outputs, scripts=True, heights=None, b0=0, block_height=None):
    """Spec sections 2-5. spent_outputs: list of (amount, scriptPubKey). scripts: part 2 (OP_CHECKSIGQOP) active.
    heights: creation height of each spent coin (a mempool coin counts as the next block's height), for the dated-spend
    rule of section 5; None skips that rule. b0: the deployment's activation height. block_height: height of the block that
    holds the spend (the next block's height in the mempool), for the rule that a dated spend comes at its horizon or later;
    None skips that half of the rule."""
    if len(spent_outputs) != len(tx.inputs):
        raise ValueError("spent_outputs length mismatch")
    results, facts, followers, dated = [], [], [], []
    for idx in range(len(tx.inputs)):
        spk = spent_outputs[idx][1]
        if not is_v(spk, 0x53):
            results.append("skipped (not v3)")
            continue
        try:
            status, fact, is_fol, d = check_input(tx, spent_outputs, idx, scripts)
        except Fail as f:
            results.append("fail: %s" % f)
            continue
        results.append(status)
        if fact:
            facts.append((spk[2:], idx, fact))
        if is_fol:
            followers.append((spk[2:], idx))
        if d is not None:
            dated.append((spk[2:], idx, b0 + 144 * d[0], d[1]))
    tx_rule = "ok"
    if not any(r.startswith("fail") for r in results):  # section 5 runs after every input passed
        tx_rule = check_facts(facts, followers)
        if tx_rule == "ok" and heights is not None:
            tx_rule = check_dated(dated, followers, heights, block_height)
    valid = tx_rule == "ok" and not any(r.startswith("fail") for r in results)
    return {"valid": valid, "inputs": results, "tx_rule": tx_rule}


def check_dated(dated, followers, heights, block_height=None):
    """Spec section 5, dated spends: the spend is at height T or above, and the coin of a dated input, and of every follower of a
    dated lead, was created at height T - DATED_MATURITY or below. The early rule is settled over every dated input first."""
    if block_height is not None:
        for q, idx, T, lead in dated:
            if block_height < T:
                return "fail: dated spend in a block before its day (early)"
    for q, idx, T, lead in dated:
        if heights[idx] > T - DATED_MATURITY:
            return "fail: dated spend of a coin newer than its horizon less the maturity"
        if lead:
            for fq, fidx in followers:
                if fq == q and fidx > idx and heights[fidx] > T - DATED_MATURITY:
                    return "fail: follower of a dated lead spends a coin newer than its horizon less the maturity"
    return "ok"


def check_facts(facts, followers):
    """Spec section 5 rule. facts: (q, idx, kind) with kind "E/W" or "open". Only E/W facts count toward uniqueness;
    a follower needs a fact of either kind at a lower input index."""
    seen = set()
    first = {}
    for q, idx, kind in facts:
        if kind == "E/W":
            if q in seen:
                return "fail: more than one fact for a program"
            seen.add(q)
        first[q] = min(first.get(q, idx), idx)
    for q, idx in followers:
        if q not in first:
            return "fail: follower without a fact for its program"
        if first[q] >= idx:
            return "fail: follower not after its fact"
    return "ok"
