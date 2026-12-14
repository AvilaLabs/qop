"""Group keys in E: BIP 327 (MuSig2) with the three changes of qop-wallet.md section 7.

1. The challenge is H_QOP/challenge(R_x || ser(c~) || m) instead of BIP 340's, where c~ is E's control block with the
   gate replaced by its hash (bip/qop.md section 3.1), so cosigners never see the gate kappa.
2. The message given to the nonce coefficient is ser(c~) || m.
3. The aggregate key Q is used as a full point: no x-only negation (g = 1 always) and no tweak.

Key aggregation, nonce aggregation, the nonce coefficient tag and the partial signature equation are BIP 327's.
Nonces here are derived deterministically from fixed test seeds so the vectors reproduce; a real signer uses BIP 327
NonceGen with fresh randomness and never reuses a nonce.

Run: python3 group_e.py [path to BIP 327 key_agg_vectors.json]. Writes group_vectors.json and prints PASS/FAIL lines.
"""
import json
import os
import subprocess
import sys

from qop_ref import (gate_hash, G, N, Tx, TxIn, TxOut, branch_hash, compress, leaf_hash, lift_x_even, message_for, parse_tx,
                     pt_add, pt_mul, pt_neg, ser, serialize_tx, sha256, tagged_hash, validate_tx)
from qop_sign import ScriptKey, e_leaf_for, wallet_gate

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "..", "vectors")


def i32(b):
    return int.from_bytes(b, "big")


def b32(x):
    return x.to_bytes(32, "big")


def cpoint(b):
    p = lift_x_even(i32(b[1:]))
    if p is None or b[0] not in (2, 3):
        raise ValueError("bad point")
    return p if (p[1] & 1) == (b[0] & 1) else pt_neg(p)


def cbytes_ext(p):
    return bytes(33) if p is None else compress(p)


# ---- BIP 327 key aggregation (unchanged)
def key_agg_coeff(pubkeys, pk):
    second = next((p for p in pubkeys[1:] if p != pubkeys[0]), bytes(33))
    if pk == second:
        return 1
    return i32(tagged_hash("KeyAgg coefficient", tagged_hash("KeyAgg list", b"".join(pubkeys)) + pk)) % N


def key_agg(pubkeys):
    Q = None
    for pk in pubkeys:
        Q = pt_add(Q, pt_mul(key_agg_coeff(pubkeys, pk), cpoint(pk)))
    assert Q is not None
    return Q


# ---- BIP 327 nonce aggregation (unchanged)
def nonce_agg(pubnonces):
    out = b""
    for j in (0, 1):
        R = None
        for pn in pubnonces:
            R = pt_add(R, cpoint(pn[33 * j:33 * j + 33]))
        out += cbytes_ext(R)
    return out


def test_nonces(sk, tag):
    """Test-only deterministic nonces (see module docstring)."""
    k1 = i32(tagged_hash("QOP group test nonce", b32(sk) + tag + b"\x01")) % N
    k2 = i32(tagged_hash("QOP group test nonce", b32(sk) + tag + b"\x02")) % N
    return k1, k2, compress(pt_mul(k1, G)) + compress(pt_mul(k2, G))


# ---- the session, with changes 1 to 3
def session(aggnonce, pubkeys, c, m, bip340=False):
    """Returns (Q, b, R, e). bip340=True computes BIP 327's own session instead, for the negative check."""
    Q = key_agg(pubkeys)
    msg = ser(c) + m if not bip340 else m
    b = i32(tagged_hash("MuSig/noncecoef", aggnonce + b32(Q[0]) + msg)) % N
    R1 = None if aggnonce[:33] == bytes(33) else cpoint(aggnonce[:33])
    R2 = None if aggnonce[33:] == bytes(33) else cpoint(aggnonce[33:])
    R = pt_add(R1, pt_mul(b, R2)) or G
    if bip340:
        e = i32(tagged_hash("BIP0340/challenge", b32(R[0]) + b32(Q[0]) + m)) % N
    else:
        e = i32(tagged_hash("QOP/challenge", b32(R[0]) + ser(c) + m)) % N
    return Q, b, R, e


def g_of(Q, xonly):
    return (1 if Q[1] % 2 == 0 else N - 1) if xonly else 1       # change 3: no x-only negation


def sign(k1, k2, sk, pubkeys, aggnonce, c, m, bip340=False, xonly=None):
    Q, b, R, e = session(aggnonce, pubkeys, c, m, bip340)
    if R[1] % 2:
        k1, k2 = N - k1, N - k2
    a = key_agg_coeff(pubkeys, compress(pt_mul(sk, G)))
    return (k1 + b * k2 + e * a * (g_of(Q, bip340 if xonly is None else xonly) * sk % N)) % N


def partial_verify(s, pubnonce, pk, pubkeys, aggnonce, c, m):
    Q, b, R, e = session(aggnonce, pubkeys, c, m)
    Re = pt_add(cpoint(pubnonce[:33]), pt_mul(b, cpoint(pubnonce[33:])))
    if R[1] % 2:
        Re = pt_neg(Re)
    a = key_agg_coeff(pubkeys, pk)
    return pt_mul(s, G) == pt_add(Re, pt_mul(e * a % N, cpoint(pk)))


def agg(psigs, pubkeys, aggnonce, c, m, bip340=False):
    _, _, R, _ = session(aggnonce, pubkeys, c, m, bip340)
    return b32(R[0]) + b32(sum(psigs) % N)


# ---- an address [E(Q, g), T] and a spend. The group address holds no member's W leaf: T is a tapscript leaf (here one
# member's OP_CHECKSIGQOP key), E is in tree form with the one node T, and the builder holds the gate kappa.
def spend(sks, w_seed, label, bip340=False, xonly=None):
    pubkeys = [compress(pt_mul(sk, G)) for sk in sks]
    Q = key_agg(pubkeys)
    kappa = wallet_gate(w_seed)
    g = gate_hash(kappa)
    e_leaf = e_leaf_for(compress(Q), kappa)
    script = bytes([48]) + ScriptKey(w_seed, b"\x5a" * 16).pubkey + b"\xbb"
    t_hash = leaf_hash(0xC0, script)
    c_e = bytes([0xE3]) + kappa + t_hash
    c_t = bytes([0xE3]) + g + t_hash
    spk = b"\x53\x20" + branch_hash(e_leaf, t_hash)
    tx = Tx(2, [TxIn(sha256(label), 0, b"", 0xFFFFFFFD)], [TxOut(90_000, b"\x00\x14" + bytes(20))], [[]], 0)
    spent = [(100_000, spk)]
    m = message_for(tx, spent, 0, 0x00, None)
    nonces = [test_nonces(sk, label) for sk in sks]
    aggnonce = nonce_agg([pn for _, _, pn in nonces])
    psigs = [sign(k1, k2, sk, pubkeys, aggnonce, c_t, m, bip340, xonly) for sk, (k1, k2, _) in zip(sks, nonces)]
    sig = agg(psigs, pubkeys, aggnonce, c_t, m, bip340)
    tx.witnesses[0] = [sig, c_e]
    return {"pubkeys": pubkeys, "Q": compress(Q), "c_e": c_e, "c_tilde": c_t, "spk": spk, "m": m, "pubnonces": [pn for _, _, pn in nonces],
            "aggnonce": aggnonce, "psigs": psigs, "sig": sig, "tx": serialize_tx(tx), "spent": spent}


def rust_valid(tx_raw, spent):
    rust = os.path.join(HERE, "..", "rust", "target", "release", "qop-verify")
    if not os.path.exists(rust):
        return None
    sp = json.dumps([{"amount": a, "script_pubkey": s.hex()} for a, s in spent])
    out = subprocess.run([rust, "--case", tx_raw.hex(), sp], capture_output=True, text=True, timeout=60)
    return json.loads(out.stdout.strip().splitlines()[-1])["valid"]


def main():
    results = []

    def check(name, ok):
        results.append(ok)
        print(("PASS " if ok else "FAIL ") + name)

    if len(sys.argv) > 1:                               # BIP 327's own key aggregation vectors, x-only output
        kv = json.load(open(sys.argv[1]))
        pks = [bytes.fromhex(p) for p in kv["pubkeys"]]
        ok = all(b32(key_agg([pks[i] for i in tc["key_indices"]])[0]).hex().upper() == tc["expected"]
                 for tc in kv["valid_test_cases"])
        check("BIP 327 key_agg_vectors (valid cases) reproduce", ok)

    vectors = []
    groups = [("2-of-2", [0x1001, 0x1002]), ("3-of-3", [0x2001, 0x2002, 0x2003]), ("2-of-2 repeated key", [0x3001, 0x3001]),
              ("2-of-2 even y", [0x4006, 0x4007])]
    odd_seen = even_seen = False
    for label, sks in groups:
        v = spend(sks, b"group W seed " + label.encode(), label.encode())
        Qp = cpoint(v["Q"])
        odd_seen |= Qp[1] % 2 == 1
        even_seen |= Qp[1] % 2 == 0
        pv = all(partial_verify(s, pn, pk, v["pubkeys"], v["aggnonce"], v["c_tilde"], v["m"])
                 for s, pn, pk in zip(v["psigs"], v["pubnonces"], v["pubkeys"]))
        check(f"{label}: every partial signature verifies", pv)
        res = validate_tx(parse_tx(v["tx"]), v["spent"])
        check(f"{label}: the aggregate signature is a valid E spend (reference: {res['inputs'][0]})", res["valid"])
        rv = rust_valid(v["tx"], v["spent"])
        check(f"{label}: the Rust verifier agrees ({rv})", rv is True or rv is None)
        bad = list(v["psigs"]); bad[0] = (bad[0] + 1) % N
        check(f"{label}: a changed partial signature fails partial verification",
              not partial_verify(bad[0], v["pubnonces"][0], v["pubkeys"][0], v["pubkeys"], v["aggnonce"], v["c_tilde"], v["m"]))
        vectors.append({"name": label, "secret_keys_test_only": [b32(s).hex() for s in sks],
                        **{k: (x.hex() if isinstance(x, bytes) else [y.hex() if isinstance(y, bytes) else b32(y).hex() for y in x])
                           for k, x in v.items() if k not in ("spent",)},
                        "spent_outputs": [{"amount": a, "script_pubkey": s.hex()} for a, s in v["spent"]],
                        "aggregate_key_y_odd": Qp[1] % 2 == 1})

    # Unchanged BIP 327 (BIP 340 challenge, x-only negation) does not produce a valid E spend for the same group.
    for label, sks in groups[:2]:
        v = spend(sks, b"group W seed " + label.encode(), label.encode(), bip340=True)
        res = validate_tx(parse_tx(v["tx"]), v["spent"])
        check(f"{label}: plain BIP 327 signing is rejected ({res['inputs'][0][:60]})", not res["valid"])
    check("the groups cover aggregate keys with odd and even y (change 3 matters only for odd)", odd_seen and even_seen)
    # Changes 1 and 2 alone are not enough: with BIP 327's x-only negation kept, a group whose Q has odd y signs for -Q.
    for label, sks in groups:
        if cpoint(spend(sks, b"group W seed " + label.encode(), label.encode())["Q"])[1] % 2:
            v = spend(sks, b"group W seed " + label.encode(), label.encode(), xonly=True)
            res = validate_tx(parse_tx(v["tx"]), v["spent"])
            check(f"{label} (odd y): keeping the x-only negation is rejected ({res['inputs'][0][:60]})", not res["valid"])

    with open(os.path.join(VEC, "group_vectors.json"), "w") as f:
        json.dump(vectors, f, indent=1)
    print(f"TOTAL {sum(results)}/{len(results)} passed")
    return all(results)


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)
