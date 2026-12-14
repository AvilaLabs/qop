"""Threshold keys in E: FROST (RFC 9591, ciphersuite FROST(secp256k1, SHA-256)) with the changes of qop-wallet.md section 7.

1. The challenge is H_QOP/challenge(R_x || ser(c~) || m) instead of the ciphersuite's H2(R || PK || msg), where c~ is E's
   control block with the gate replaced by its hash (bip/qop.md section 3.1).
2. The message given to the binding factors (H4) is ser(c~) || m.
3. The group key PK is used as a full point: no x-only negation and no tweak. The group commitment R must have even y,
   as E reads only R_x, so when R has odd y every signer negates both of its nonces, which negates R.

Shares, nonce generation, the commitment list encoding, binding factors, Lagrange coefficients and the signature share
equation are RFC 9591's. The trusted dealer and the fixed nonce randomness are test-only, so the vectors reproduce; a real
group runs a DKG and draws fresh randomness for every signing session.

Run: python3 group_frost.py [path to the CFRG frost-secp256k1-sha256.json]. With the path, plain RFC 9591 signing is
first checked against the published vector. Writes frost_vectors.json and prints PASS/FAIL lines.
"""
import hashlib
import json
import os
import sys

from qop_ref import gate_hash, G, N, Tx, TxIn, TxOut, branch_hash, compress, leaf_hash, message_for, parse_tx, pt_add, pt_mul, pt_neg, \
    ser, serialize_tx, sha256, tagged_hash, validate_tx
from qop_sign import ScriptKey, e_leaf_for, wallet_gate
from group_e import b32, cpoint, i32, rust_valid

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "..", "vectors")
CTX = b"FROST-secp256k1-SHA256-v1"


# ---- RFC 9591 section 6.5 hash functions (hash_to_field from RFC 9380 with expand_message_xmd, SHA-256, L = 48)
def expand_message_xmd(msg, dst, n_bytes):
    b_in = 64
    ell = -(-n_bytes // 32)
    assert ell <= 255 and len(dst) <= 255
    dst_prime = dst + bytes([len(dst)])
    b0 = hashlib.sha256(bytes(b_in) + msg + n_bytes.to_bytes(2, "big") + b"\x00" + dst_prime).digest()
    bs = [hashlib.sha256(b0 + b"\x01" + dst_prime).digest()]
    for i in range(2, ell + 1):
        bs.append(hashlib.sha256(bytes(x ^ y for x, y in zip(b0, bs[-1])) + bytes([i]) + dst_prime).digest())
    return b"".join(bs)[:n_bytes]


def h2f(msg, label):
    return i32(expand_message_xmd(msg, CTX + label, 48)) % N


def H1(m): return h2f(m, b"rho")
def H2(m): return h2f(m, b"chal")
def H3(m): return h2f(m, b"nonce")
def H4(m): return hashlib.sha256(CTX + b"msg" + m).digest()
def H5(m): return hashlib.sha256(CTX + b"com" + m).digest()


# ---- RFC 9591 sections 4 and 5
def nonce_generate(secret, rand32):
    return H3(rand32 + b32(secret))


def commit(secret, hiding_rand, binding_rand):
    d, e = nonce_generate(secret, hiding_rand), nonce_generate(secret, binding_rand)
    return d, e, compress(pt_mul(d, G)), compress(pt_mul(e, G))


def encode_commitments(comms):
    return b"".join(b32(i) + D + E for i, D, E in sorted(comms))


def binding_factors(pk_enc, comms, msg):
    prefix = pk_enc + H4(msg) + H5(encode_commitments(comms))
    return {i: H1(prefix + b32(i)) for i, _, _ in comms}


def group_commitment(comms, rho):
    R = None
    for i, D, E in comms:
        R = pt_add(R, pt_add(cpoint(D), pt_mul(rho[i], cpoint(E))))
    return R


def lagrange(i, ids):
    num = den = 1
    for j in ids:
        if j != i:
            num = num * j % N
            den = den * (j - i) % N
    return num * pow(den, -1, N) % N


def session(pk, comms, c, m, qop=True):
    """Returns (rho, R, flip, challenge). qop=False is plain RFC 9591 with msg = m."""
    pk_enc = compress(pk)
    rho = binding_factors(pk_enc, comms, ser(c) + m if qop else m)
    R = group_commitment(comms, rho)
    if not qop:
        return rho, R, False, H2(compress(R) + pk_enc + m)
    flip = R[1] % 2 == 1                                  # change 3: R must have even y
    if flip:
        R = pt_neg(R)
    return rho, R, flip, i32(tagged_hash("QOP/challenge", b32(R[0]) + ser(c) + m)) % N


def sign_share(i, share, d, e, pk, comms, c, m, qop=True, skip_flip=False):
    rho, R, flip, ch = session(pk, comms, c, m, qop)
    if flip and not skip_flip:
        d, e = N - d, N - e
    ids = [j for j, _, _ in comms]
    return (d + e * rho[i] + lagrange(i, ids) * share * ch) % N


def verify_share(i, z, pub_share, pk, comms, c, m):
    rho, R, flip, ch = session(pk, comms, c, m)
    _, D, E = next(x for x in comms if x[0] == i)
    Ri = pt_add(cpoint(D), pt_mul(rho[i], cpoint(E)))
    if flip:
        Ri = pt_neg(Ri)
    ids = [j for j, _, _ in comms]
    return pt_mul(z, G) == pt_add(Ri, pt_mul(lagrange(i, ids) * ch % N, pub_share))


def dealer(secret, coeffs, n):
    """Shamir shares f(i) for i = 1..n, f(0) = secret (RFC 9591 appendix C, test-only trusted dealer)."""
    return {i: sum(a * pow(i, k, N) for k, a in enumerate([secret] + coeffs)) % N for i in range(1, n + 1)}


# ---- the published vector, plain RFC 9591
def check_rfc_vector(path, check):
    d = json.load(open(path))
    inp = d["inputs"]
    sk = i32(bytes.fromhex(inp["group_secret_key"]))
    pk = pt_mul(sk, G)
    check("RFC 9591 vector: group public key", compress(pk).hex() == inp["group_public_key"])
    shares = dealer(sk, [i32(bytes.fromhex(x)) for x in inp["share_polynomial_coefficients"]], int(d["config"]["MAX_PARTICIPANTS"]))
    check("RFC 9591 vector: participant shares",
          all(b32(shares[p["identifier"]]).hex() == p["participant_share"] for p in inp["participant_shares"]))
    msg = bytes.fromhex(inp["message"])
    r1 = d["round_one_outputs"]["outputs"]
    nonces, comms = {}, []
    ok = True
    for o in r1:
        i = o["identifier"]
        dd, ee, D, E = commit(shares[i], bytes.fromhex(o["hiding_nonce_randomness"]), bytes.fromhex(o["binding_nonce_randomness"]))
        ok &= b32(dd).hex() == o["hiding_nonce"] and b32(ee).hex() == o["binding_nonce"]
        ok &= D.hex() == o["hiding_nonce_commitment"] and E.hex() == o["binding_nonce_commitment"]
        nonces[i] = (dd, ee)
        comms.append((i, D, E))
    check("RFC 9591 vector: nonces and commitments", ok)
    rho = binding_factors(compress(pk), comms, msg)
    check("RFC 9591 vector: binding factors", all(b32(rho[o["identifier"]]).hex() == o["binding_factor"] for o in r1))
    z = {}
    for o in d["round_two_outputs"]["outputs"]:
        i = o["identifier"]
        z[i] = sign_share(i, shares[i], *nonces[i], pk, comms, b"", msg, qop=False)
    check("RFC 9591 vector: signature shares",
          all(b32(z[o["identifier"]]).hex() == o["sig_share"] for o in d["round_two_outputs"]["outputs"]))
    _, R, _, _ = session(pk, comms, b"", msg, qop=False)
    check("RFC 9591 vector: final signature", (compress(R) + b32(sum(z.values()) % N)).hex() == d["final_output"]["sig"])


# ---- an address [E(PK, g), T] and a threshold spend; T is a tapscript leaf, no member's W leaf is in the address
def spend(label, secret, coeffs, n, signers, qop=True, skip_flip=False):
    pk = pt_mul(secret, G)
    shares = dealer(secret, coeffs, n)
    seed = b"frost W seed " + label
    kappa = wallet_gate(seed)
    e_leaf = e_leaf_for(compress(pk), kappa)
    t_hash = leaf_hash(0xC0, bytes([48]) + ScriptKey(seed, b"\x5a" * 16).pubkey + b"\xbb")
    c_e = bytes([0xE3]) + kappa + t_hash
    c_t = bytes([0xE3]) + gate_hash(kappa) + t_hash
    spk = b"\x53\x20" + branch_hash(e_leaf, t_hash)
    tx = Tx(2, [TxIn(sha256(b"frost " + label), 0, b"", 0xFFFFFFFD)], [TxOut(90_000, b"\x00\x14" + bytes(20))], [[]], 0)
    spent = [(100_000, spk)]
    m = message_for(tx, spent, 0, 0x00, None)
    nonces, comms = {}, []
    for i in signers:
        hr = tagged_hash("QOP frost test nonce", label + bytes([i, 1]))
        br = tagged_hash("QOP frost test nonce", label + bytes([i, 2]))
        dd, ee, D, E = commit(shares[i], hr, br)
        nonces[i] = (dd, ee)
        comms.append((i, D, E))
    z = {i: sign_share(i, shares[i], *nonces[i], pk, comms, c_t, m, qop, skip_flip) for i in signers}
    rho, R, flip, ch = session(pk, comms, c_t, m, qop)
    sig = b32(R[0]) + b32(sum(z.values()) % N)
    tx.witnesses[0] = [sig, c_e]
    return {"pk": pk, "shares": shares, "comms": comms, "z": z, "flip": flip, "c_e": c_e, "c_tilde": c_t, "m": m, "sig": sig,
            "tx": serialize_tx(tx), "spent": spent, "spk": spk}


def main():
    results = []

    def check(name, ok):
        results.append(ok)
        print(("PASS " if ok else "FAIL ") + name)

    if len(sys.argv) > 1:
        check_rfc_vector(sys.argv[1], check)

    groups = [(b"2-of-3, signers 1 and 3", 0x5001, [0x5002], 3, [1, 3]),
              (b"2-of-3, signers 1 and 2", 0x5001, [0x5002], 3, [1, 2]),
              (b"2-of-3, signers 2 and 3", 0x5001, [0x5002], 3, [2, 3]),
              (b"3-of-5, signers 1, 4 and 5", 0x6001, [0x6002, 0x6003], 5, [1, 4, 5]),
              (b"3-of-5, signers 2, 3 and 4", 0x6001, [0x6002, 0x6003], 5, [2, 3, 4]),
              (b"2-of-2, group key with even y", 0x7007, [0x7005], 2, [1, 2])]
    vectors, flips, pk_odd = [], set(), set()
    for label, secret, coeffs, n, signers in groups:
        v = spend(label, secret, coeffs, n, signers)
        name = label.decode()
        flips.add(v["flip"]); pk_odd.add(v["pk"][1] % 2)
        pv = all(verify_share(i, v["z"][i], pt_mul(v["shares"][i], G), v["pk"], v["comms"], v["c_tilde"], v["m"]) for i in signers)
        check(f"{name}: every signature share verifies (R negated: {v['flip']})", pv)
        res = validate_tx(parse_tx(v["tx"]), v["spent"])
        check(f"{name}: the aggregate is a valid E spend (reference: {res['inputs'][0]})", res["valid"])
        rv = rust_valid(v["tx"], v["spent"])
        check(f"{name}: the Rust verifier agrees ({rv})", rv is True or rv is None)
        i0 = signers[0]
        check(f"{name}: a changed signature share fails verification",
              not verify_share(i0, (v["z"][i0] + 1) % N, pt_mul(v["shares"][i0], G), v["pk"], v["comms"], v["c_tilde"], v["m"]))
        vectors.append({"name": name, "group_secret_key_test_only": b32(secret).hex(), "max_participants": n,
                        "shares_test_only": {str(i): b32(s).hex() for i, s in v["shares"].items()},
                        "group_public_key": compress(v["pk"]).hex(), "signers": signers,
                        "commitments": [{"identifier": i, "hiding": D.hex(), "binding": E.hex()} for i, D, E in v["comms"]],
                        "signature_shares": {str(i): b32(z).hex() for i, z in v["z"].items()},
                        "group_commitment_negated": v["flip"], "c_e": v["c_e"].hex(), "c_tilde": v["c_tilde"].hex(), "m": v["m"].hex(), "sig": v["sig"].hex(),
                        "tx": v["tx"].hex(), "spent_outputs": [{"amount": a, "script_pubkey": s.hex()} for a, s in v["spent"]]})
    check("the groups cover R with odd and even y, and group keys with odd and even y", flips == {False, True} and pk_odd == {0, 1})

    # Plain RFC 9591 signing (its own challenge, full R) gives no valid E spend: the R_x || z form fails recovery or commitment.
    for label, secret, coeffs, n, signers in groups[:2]:
        v = spend(label, secret, coeffs, n, signers, qop=False)
        res = validate_tx(parse_tx(v["tx"]), v["spent"])
        check(f"{label.decode()}: plain RFC 9591 signing is rejected ({res['inputs'][0][:60]})", not res["valid"])
    # Change 3 matters: without the nonce negation, a session whose R has odd y gives a signature for the wrong R.
    for label, secret, coeffs, n, signers in groups:
        if spend(label, secret, coeffs, n, signers)["flip"]:
            v = spend(label, secret, coeffs, n, signers, skip_flip=True)
            res = validate_tx(parse_tx(v["tx"]), v["spent"])
            check(f"{label.decode()} (R odd): skipping the nonce negation is rejected ({res['inputs'][0][:60]})", not res["valid"])

    with open(os.path.join(VEC, "frost_vectors.json"), "w") as f:
        json.dump(vectors, f, indent=1)
    print(f"TOTAL {sum(results)}/{len(results)} passed")
    return all(results)


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)
