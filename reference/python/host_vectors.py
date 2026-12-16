#!/usr/bin/env python3
"""Writes host_vectors.json for qop_host (bip/qop-wallet.md section 4 rule 5).

Signing rules: every base case uses a fresh seed, and each W key and tree position signs exactly one message, once.
Negative vectors never sign. They change only host-side inputs (requested j, hash type, q, the host's tx, the request),
add or remove response fields, or reuse bytes an honest base case already produced. The non-minimal counter case
reuses the existing signature in vectors.json ("W non-minimal ctr accepted by consensus"); nothing is regenerated.
The signer is deterministic, so running this script again writes the same bytes."""
import copy
import hashlib
import json
import os

from qop_ref import (Tx, TxIn, TxOut, parse_tx, serialize_tx, validate_tx, message_for, sha256, leaf_hash, branch_hash)
from qop_ref import sib_hash
from qop_sign import Address, e_leaf_for, e_pubkey, tree_content, tree_path, wallet_gate
import qop_host as host

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "..", "vectors")
FOREIGN = b"\x00\x14" + b"\x09" * 20   # a non-v3 spent output

bases = {}     # name -> {"tx": signed hex, "spent_outputs": [...], "keys": [[q, j, m], ...] (W signatures made)}
vectors = []


def hx(v):
    return None if v is None else v.hex()


def spent_json(spent):
    return [{"amount": a, "script_pubkey": s.hex()} for a, s in spent]


def mk_tx(tag, n_in):
    ins = [TxIn(sha256(("%s-%d" % (tag, i)).encode()), i, b"", 0xFFFFFFFD) for i in range(n_in)]
    outs = [TxOut(1000 + 7 * k, b"\x00\x14" + bytes([k]) * 20) for k in range(2)]
    return Tx(2, ins, outs, [[] for _ in range(n_in)], 500000)


def address(tag, h=1):
    """Fresh keys from the case tag."""
    sk = int.from_bytes(hashlib.sha256(b"host-vec-sk-" + tag.encode()).digest(), "big") % (2 ** 255) + 1
    return Address(sk, b"host-vec-seed-" + tag.encode(), h)


def fields_of(kind, h, wit):
    if kind == "E":
        return {"E_SIG": wit[0], "CONTROL": wit[1]}
    if h:
        return {"W_SIG": wit[0], "TREE_PATH": wit[1], "CONTROL": wit[2]}
    return {"W_SIG": wit[0], "CONTROL": wit[1]}


def req(addr, kind, ht, j=0):
    r = {"q": addr.q, "h": addr.h or 0, "leaf": kind, "j": j, "hash_type": ht}
    if getattr(addr, "depth", 1) != 1:
        r["depth"] = addr.depth       # control block depth; absent means the default 1
    return r


class DeepAddress(Address):
    """Three leaves: q = branch(branch(E, W), X). The W control block has depth 2; E's is the tree form with two nodes.
    Same interface as Address."""
    depth = 2

    def __init__(self, sk, seed):
        self.sk, self.seed, self.h, self.cert = sk, seed, 1, False
        self.x_leaf = leaf_hash(0x52, b"third leaf")
        self.kappa = wallet_gate(seed)
        self.e_leaf = e_leaf_for(e_pubkey(sk), self.kappa)
        self.c_w = bytes([0xE5]) + self.e_leaf + self.x_leaf
        self.w_leaf = leaf_hash(0xE4, tree_content(seed, self.c_w, 1))
        self.w_node = sib_hash(self.w_leaf[:16])
        self.c_e = bytes([0xE3]) + self.kappa + self.w_node + self.x_leaf
        self.q = branch_hash(branch_hash(self.e_leaf, self.w_node), self.x_leaf)
        self.spk = b"\x53\x20" + self.q


def deep_address(tag):
    sk = int.from_bytes(hashlib.sha256(b"host-vec-sk-" + tag.encode()).digest(), "big") % (2 ** 255) + 1
    return DeepAddress(sk, b"host-vec-seed-" + tag.encode())


def make_base(name, plan, n_extra_foreign=0):
    """plan: list of (addr, kind, ht, j, role) per v3 input, role 'sign' or 'follow'. One signature per 'sign' entry.
    Returns a base dict with the unsigned host tx, spent outputs, request, honest response and signed tx."""
    n = len(plan) + n_extra_foreign
    tx = mk_tx(name, n)
    spent = [(50000 + i, a.spk) for i, (a, _, _, _, _) in enumerate(plan)] + [(7000, FOREIGN)] * n_extra_foreign
    request = [req(a, k, ht, j) for a, k, ht, j, _ in plan] + [None] * n_extra_foreign
    response, signed = [], copy.deepcopy(tx)
    keys = []
    msg4 = message_for(tx, spent, 0, 0x04, None) if any(p[2] == 0x04 for p in plan) else None
    for i, (a, kind, ht, j, role) in enumerate(plan):
        if role == "follow":
            response.append({"FOLLOWER": b""})
            signed.witnesses[i] = [b"\x04"]
            continue
        m = msg4 if ht == 0x04 else message_for(tx, spent, i, ht, None)
        wit = a.e_witness(m, ht) if kind == "E" else a.w_witness(m, ht, j)
        response.append(fields_of(kind, a.h or 0, wit))
        signed.witnesses[i] = wit
        if kind == "W":
            keys.append([a.q.hex(), j if a.h else None, m.hex()])
    response += [{} for _ in range(n_extra_foreign)]
    res = validate_tx(signed, spent, scripts=False)
    assert res["valid"], (name, res)
    bases[name] = {"tx": serialize_tx(signed).hex(), "spent_outputs": spent_json(spent), "keys": keys}
    return {"name": name, "tx": tx, "spent": spent, "request": request, "response": response}


def psbt_args(tx, spent, request, response):
    return {"tx": serialize_tx(tx).hex(), "spent_outputs": spent_json(spent),
            "request": [None if r is None else dict(r, q=r["q"].hex()) for r in request],
            "response": [{k: v.hex() for k, v in f.items()} for f in response]}


def w_args(q, h, req_j, ht, tx, spent, idx, control, sig, path, expected_depth=None):
    a = {"q": q.hex(), "h": h, "req_j": req_j, "req_hash_type": ht, "tx": serialize_tx(tx).hex(),
         "spent_outputs": spent_json(spent), "input_index": idx, "control": control.hex(), "sig": sig.hex(),
         "path": hx(path)}
    if expected_depth is not None:
        a["expected_depth"] = expected_depth
    return a


def add(name, base, fn, args, ok, reason=None):
    vectors.append({"name": name, "base": base, "fn": fn, "args": args, "expected": {"ok": ok, "reason": reason}})


def add_psbt(name, base, b, ok, reason=None, mut=None, tx=None):
    request, response = copy.deepcopy(b["request"]), copy.deepcopy(b["response"])
    tx = tx or b["tx"]
    if mut:
        mut(request, response)
    add(name, base["name"] if isinstance(base, dict) else base, "psbt", psbt_args(tx, b["spent"], request, response),
        ok, reason)
    vectors[-1]["expected"]["e_exposed"] = exposed_by(request, response, b["spent"])


def exposed_by(request, response, spent):
    """bip/qop-wallet.md section 4 rule 8, written out here apart from qop_host.e_exposed. An E request marks its q
    pending before it is sent, and any answer but a clean refusal (no field on any input) makes the mark final. A control
    block starting 0xe3 exposes its input's address, whether or not the response passes."""
    if not any(response):
        return []   # a clean refusal clears the pending marks
    out = []
    for i, rq in enumerate(request):
        spk = spent[i][1]
        q = rq["q"] if rq is not None else (spk[2:] if len(spk) == 34 and spk[:2] == b"\x53\x20" else None)
        ctl = response[i].get("CONTROL", b"") if i < len(response) else b""
        if q is not None and ((rq is not None and rq["leaf"] == "E") or ctl[:1] == b"\xe3") and q.hex() not in out:
            out.append(q.hex())
    return sorted(out)


def run():
    # ---- honest base cases, one fresh key and position each
    a_s0 = address("w-h1-j0-0x00")
    B_s0 = make_base("w-h1-j0-0x00", [(a_s0, "W", 0x00, 0, "sign")])
    a_s1 = address("w-h1-j0-0x01")
    B_s1 = make_base("w-h1-j0-0x01", [(a_s1, "W", 0x01, 0, "sign")])
    a_s81 = address("w-h1-j0-0x81")
    B_s81 = make_base("w-h1-j0-0x81", [(a_s81, "W", 0x81, 0, "sign")])
    a_t = address("w-tree-h2-j1", 2)
    B_t = make_base("w-tree-h2-j1", [(a_t, "W", 0x00, 1, "sign")])
    a_t2 = address("w-tree-h2-j2", 2)
    B_t2 = make_base("w-tree-h2-j2", [(a_t2, "W", 0x00, 2, "sign")])
    a_t3 = address("w-tree-h3-j5-0x03", 3)
    B_t3 = make_base("w-tree-h3-j5-0x03", [(a_t3, "W", 0x03, 5, "sign")])
    a_e = address("e-0x00")
    B_e = make_base("e-0x00", [(a_e, "E", 0x00, 0, "sign")])
    a_e1 = address("e-0x01")
    B_e1 = make_base("e-0x01", [(a_e1, "E", 0x01, 0, "sign")])
    a_w4 = address("tw-w-two-inputs")
    B_w4 = make_base("tw-w-two-inputs", [(a_w4, "W", 0x04, 0, "sign"), (a_w4, "W", 0x04, 0, "follow")])
    a_w4b = address("tw-mixed-A")
    a_e4b = address("tw-mixed-B")
    B_mix = make_base("tw-mixed-four-inputs-and-foreign",
                      [(a_w4b, "W", 0x04, 0, "sign"), (a_e4b, "E", 0x04, 0, "sign"),
                       (a_w4b, "W", 0x04, 0, "follow"), (a_e4b, "E", 0x04, 0, "follow")], 1)
    a_tp = address("tw-tree-h1-j0", 1)
    B_tp = make_base("tw-tree-h1-j0", [(a_tp, "W", 0x04, 0, "sign"), (a_tp, "W", 0x04, 0, "follow")])
    a_two = address("two-plain-inputs")
    a_two2 = address("two-plain-inputs-b", 1)
    B_two = make_base("two-plain-inputs", [(a_two, "W", 0x00, 0, "sign"), (a_two2, "W", 0x01, 0, "sign")])

    # ---- existing non-minimal-counter signature, loaded from vectors.json, never regenerated
    ex = [v for v in json.load(open(os.path.join(VEC, "vectors.json")))["vectors"]
          if v["name"] == "W non-minimal ctr accepted by consensus"][0]
    ex_tx = parse_tx(bytes.fromhex(ex["tx"]))
    ex_spent = [(o["amount"], bytes.fromhex(o["script_pubkey"])) for o in ex["spent_outputs"]]
    bases["existing-non-minimal-counter"] = {"tx": ex["tx"], "spent_outputs": ex["spent_outputs"], "keys": None}
    ex_sig, ex_path, ex_c = ex_tx.witnesses[0]
    ex_q = ex_spent[0][1][2:]

    def one(B):
        """(q, h, j, ht, control, sig, path) of the single-input base."""
        r = B["request"][0]
        f = B["response"][0]
        return r["q"], r["h"], r["j"], r["hash_type"], f["CONTROL"], f.get("W_SIG"), f.get("TREE_PATH")

    def w_vec(name, B, ok, reason=None, **kw):
        q, h, j, ht, c, sig, path = one(B)
        a = dict(q=q, h=h, req_j=j, req_hash_type=ht, tx=B["tx"], spent=B["spent"], idx=0, control=c, sig=sig,
                 path=path, expected_depth=None)
        a.update(kw)
        add(name, B["name"], "w", w_args(a["q"], a["h"], a["req_j"], a["req_hash_type"], a["tx"], a["spent"],
                                         a["idx"], a["control"], a["sig"], a["path"], a["expected_depth"]), ok, reason)

    # ---- check_w_response: honest
    for B in (B_s0, B_s1, B_s81, B_t, B_t2, B_t3):
        w_vec("w honest " + B["name"], B, True)
    for B in (B_w4, B_tp):
        w_vec("w honest 0x04 lead " + B["name"], B, True)

    # ---- check_w_response: negatives from host-side changes or reused bytes
    w_vec("w tree sig at j=1 checked with requested j=2", B_t, False, "path", req_j=2)
    w_vec("w tree sig at j=1 checked with requested j=0", B_t, False, "path", req_j=0)
    w_vec("w tree path checked as h=3", B_t, False, "path", h=3)
    w_vec("w tree path checked as h=0 (the single form is gone)", B_t, False, "request: bad h", h=0)
    w_vec("w tree sig with path removed", B_t, False, "path", path=None)
    w_vec("w request with h=0 and a path supplied (tree path reused from another base)", B_s0, False, "request: bad h", h=0,
          path=one(B_t)[6])
    w_vec("w honest 267-byte 0x01 sig checked with requested type 0x00", B_s1, False, "sig", req_hash_type=0x00)
    w_vec("w honest 266-byte sig checked with requested type 0x01", B_s0, False, "sig", req_hash_type=0x01)
    w_vec("w honest 0x01 sig checked with requested type 0x81", B_s1, False, "sig", req_hash_type=0x81)
    w_vec("w honest 0x81 sig checked with requested type 0x01", B_s81, False, "sig", req_hash_type=0x01)
    w_vec("w honest 0x03 tree sig checked with requested type 0x04", B_t3, False, "sig", req_hash_type=0x04)
    w_vec("w control block of another address (tree base j=2)", B_t, False, "", control=one(B_t2)[4])
    w_vec("w control block of another h=1 address", B_t, False, "", control=one(B_s0)[4])
    w_vec("w q of another address", B_s0, False, "q: input does not spend q", q=one(B_s1)[0])
    w_vec("w E control block (0xe2) when W requested", B_s0, False, "control: leaf version", control=one(B_e)[4])
    w_vec("w control block with a non-multiple-of-32 length", B_s0, False, "control: bad length",
          control=one(B_s0)[4][:-1])
    w_vec("w control block with the low bit clear", B_s0, False, "control: leaf version",
          control=bytes([0xE4]) + one(B_s0)[4][1:])
    w_vec("w control block of leaf version 0xc0", B_s0, False, "control: leaf version",
          control=bytes([0xC1]) + one(B_s0)[4][1:])
    # host tx differing from the signed one
    t1 = copy.deepcopy(B_s0["tx"])
    t1.outputs[0].amount += 1
    w_vec("w host tx with a changed output amount", B_s0, False, "consensus", tx=t1)
    t2 = copy.deepcopy(B_t["tx"])
    t2.locktime += 1
    w_vec("w host tx with a changed locktime", B_t, False, "consensus", tx=t2)
    t3 = copy.deepcopy(B_s1["tx"])
    t3.inputs[0].sequence = 0xFFFFFFFE
    w_vec("w host tx with a changed sequence", B_s1, False, "consensus", tx=t3)
    w_vec("w host spent output amount differs", B_s0, False, "consensus", spent=[(B_s0["spent"][0][0] + 1,
                                                                             B_s0["spent"][0][1])])
    t4 = copy.deepcopy(B_w4["tx"])
    t4.outputs[1].amount += 1
    w_vec("w 0x04 lead with a host tx differing in an output", B_w4, False, "consensus", tx=t4)
    # non-minimal counter: existing signature from vectors.json
    add("w non-minimal counter (existing vector, nth_valid=1)", "existing-non-minimal-counter", "w",
        w_args(ex_q, 1, 0, 0x00, ex_tx, ex_spent, 0, ex_c, ex_sig, ex_path), False, "counter")

    # ---- check_e_response (via psbt-level vectors below plus direct)
    for B in (B_e, B_e1):
        r, f = B["request"][0], B["response"][0]
        add("e honest " + B["name"], B["name"], "e",
            {"q": r["q"].hex(), "req_hash_type": r["hash_type"], "tx": serialize_tx(B["tx"]).hex(),
             "spent_outputs": spent_json(B["spent"]), "input_index": 0, "control": f["CONTROL"].hex(),
             "sig": f["E_SIG"].hex()}, True)
    r, f = B_e["request"][0], B_e["response"][0]
    e_base = {"q": r["q"].hex(), "req_hash_type": 0, "tx": serialize_tx(B_e["tx"]).hex(),
              "spent_outputs": spent_json(B_e["spent"]), "input_index": 0, "control": f["CONTROL"].hex(),
              "sig": f["E_SIG"].hex()}
    add("e W control block (0xe4) when E requested", "e-0x00", "e", dict(e_base, control=one(B_s0)[4].hex()), False,
        "control: leaf version")
    add("e 64-byte sig checked with requested type 0x01", "e-0x00", "e", dict(e_base, req_hash_type=1), False, "sig")
    add("e 65-byte 0x01 sig checked with requested type 0x00", "e-0x01", "e",
        dict(e_base, sig=B_e1["response"][0]["E_SIG"].hex(), control=B_e1["response"][0]["CONTROL"].hex(),
             q=B_e1["request"][0]["q"].hex(), tx=serialize_tx(B_e1["tx"]).hex(),
             spent_outputs=spent_json(B_e1["spent"])), False, "sig")
    add("e control block of another address", "e-0x00", "e", dict(e_base, control=B_e1["response"][0]["CONTROL"].hex()),
        False, "")
    t5 = copy.deepcopy(B_e["tx"])
    t5.outputs[0].amount += 1
    add("e host tx differing from the signed one", "e-0x00", "e", dict(e_base, tx=serialize_tx(t5).hex()), False,
        "does not reach q")

    # ---- check_psbt_response: honest
    for B in (B_s0, B_s1, B_s81, B_t, B_t2, B_t3, B_e, B_e1, B_w4, B_mix, B_tp, B_two):
        add_psbt("psbt honest " + B["name"], B, B, True)

    # ---- check_psbt_response: field negatives (only the response dict or request dict changes)
    def put(i, k, v):
        def f(rq, rs):
            rs[i][k] = v
        return f

    def drop(i, k):
        def f(rq, rs):
            del rs[i][k]
        return f

    e_sig = B_e["response"][0]["E_SIG"]
    add_psbt("psbt extra proprietary field", B_s0, B_s0, False, "fields: unexpected", put(0, "PROPRIETARY:aa", b"\x01"))
    add_psbt("psbt extra proprietary field on a tree key", B_t, B_t, False, "fields: unexpected",
             put(0, "PROPRIETARY:aa", b""))
    add_psbt("psbt E_SIG present when W requested", B_s0, B_s0, False, "fields: unexpected", put(0, "E_SIG", e_sig))
    add_psbt("psbt W_SIG present when E requested", B_e, B_e, False, "fields: unexpected",
             put(0, "W_SIG", B_s0["response"][0]["W_SIG"]))
    add_psbt("psbt TREE_PATH of the wrong height for an h=1 key", B_s0, B_s0, False, "path",
             put(0, "TREE_PATH", B_t["response"][0]["TREE_PATH"]))
    add_psbt("psbt TREE_PATH missing for a tree key", B_t, B_t, False, "fields: missing", drop(0, "TREE_PATH"))
    add_psbt("psbt CONTROL missing", B_s0, B_s0, False, "fields: missing", drop(0, "CONTROL"))
    add_psbt("psbt W_SIG missing", B_s0, B_s0, False, "fields: missing", drop(0, "W_SIG"))
    add_psbt("psbt E_SIG missing", B_e, B_e, False, "fields: missing", drop(0, "E_SIG"))
    add_psbt("psbt E request refused cleanly (no fields)", B_e, B_e, False, "fields: missing",
             lambda rq, rs: [r.clear() for r in rs])
    add_psbt("psbt FOLLOWER on a non-0x04 input", B_s0, B_s0, False, "fields: unexpected", put(0, "FOLLOWER", b""))
    add_psbt("psbt POSITION field echoed back", B_t, B_t, False, "fields: unexpected",
             put(0, "POSITION", B_t["response"][0]["TREE_PATH"][:4]))
    add_psbt("psbt DERIVATION field echoed back", B_s0, B_s0, False, "fields: unexpected", put(0, "DERIVATION", b"\x00"))
    add_psbt("psbt field value not empty on FOLLOWER", B_w4, B_w4, False, "follower: value not empty",
             put(1, "FOLLOWER", b"\x01"))
    # request side
    def req_j(j):
        def f(rq, rs):
            rq[0]["j"] = j
        return f
    add_psbt("psbt tree sig at j=1 with requested j=2", B_t, B_t, False, "path", req_j(2))

    def req_ht(ht):
        def f(rq, rs):
            rq[0]["hash_type"] = ht
        return f
    add_psbt("psbt 0x01 sig with requested type 0x00", B_s1, B_s1, False, "sig", req_ht(0x00))
    add_psbt("psbt 0x00 sig with requested type 0x01", B_s0, B_s0, False, "sig", req_ht(0x01))
    add_psbt("psbt W response when E requested", B_s0, B_s0, False, "fields", lambda rq, rs: rq[0].update(leaf="E"))
    add_psbt("psbt E response when W requested", B_e, B_e, False, "fields", lambda rq, rs: rq[0].update(leaf="W"))
    add_psbt("psbt request q of another address", B_s0, B_s0, False, "request: input does not spend q",
             lambda rq, rs: rq[0].update(q=a_s1.q))
    # control and tx
    add_psbt("psbt control block of another address", B_t, B_t, False, "",
             put(0, "CONTROL", B_t2["response"][0]["CONTROL"]))
    add_psbt("psbt E control block (0xe2) when W requested", B_s0, B_s0, False, "control: leaf version",
             put(0, "CONTROL", B_e["response"][0]["CONTROL"]))
    t6 = copy.deepcopy(B_t["tx"])
    t6.outputs[1].amount += 3
    add_psbt("psbt host tx differs from the signed one", B_t, B_t, False, "consensus", tx=t6)
    t7 = copy.deepcopy(B_e["tx"])
    t7.outputs[1].amount += 3
    add_psbt("psbt host tx differs from the signed one (E)", B_e, B_e, False, "does not reach q", tx=t7)
    # non-requested input and extra signature
    add_psbt("psbt field on a non-QOP input", B_mix, B_mix, False, "fields: input not requested",
             put(4, "CONTROL", B_s0["response"][0]["CONTROL"]))
    add_psbt("psbt signature on second input that was not asked", B_two, B_two, False, "fields: unexpected",
             put(1, "E_SIG", e_sig))
    add_psbt("psbt response with a missing input entry", B_two, B_two, False, "request: length mismatch",
             lambda rq, rs: rs.pop())

    # ---- 0x04 leads and followers
    def swap(rq, rs):
        rs[0], rs[1] = rs[1], rs[0]
    add_psbt("psbt lead not on lowest-indexed input (lead and follower swapped)", B_w4, B_w4, False, "fields", swap)
    add_psbt("psbt follower flag on the lead input too", B_w4, B_w4, False, "fields: unexpected", put(0, "FOLLOWER", b""))
    add_psbt("psbt follower input also carries a W_SIG", B_w4, B_w4, False, "fields: unexpected",
             put(1, "W_SIG", B_w4["response"][0]["W_SIG"]))
    add_psbt("psbt follower input carries a full lead response", B_w4, B_w4, False, "fields: unexpected",
             lambda rq, rs: rs.__setitem__(1, copy.deepcopy(rs[0])))
    add_psbt("psbt follower flag missing on the second input", B_w4, B_w4, False, "fields: missing",
             lambda rq, rs: rs.__setitem__(1, {}))
    add_psbt("psbt lead missing on the lowest input, follower flag on both", B_w4, B_w4, False, "fields: unexpected",
             lambda rq, rs: rs.__setitem__(0, {"FOLLOWER": b""}))
    add_psbt("psbt follower flag on the wrong input of a mixed 0x04 tx", B_mix, B_mix, False, "fields",
             lambda rq, rs: rs.__setitem__(slice(0, 3, 2), [rs[2], rs[0]]))
    add_psbt("psbt mixed 0x04 tx, lead of B moved to index 3", B_mix, B_mix, False, "fields",
             lambda rq, rs: (rs.__setitem__(1, {"FOLLOWER": b""}), rs.__setitem__(3, B_mix["response"][1])))
    add_psbt("psbt 0x04 tree key follower with a path", B_tp, B_tp, False, "fields: unexpected",
             put(1, "TREE_PATH", B_tp["response"][0]["TREE_PATH"]))
    add_psbt("psbt 0x04 request with a mixed hash type at one q", B_w4, B_w4, False, "request",
             lambda rq, rs: rq[1].update(hash_type=0x01))
    add_psbt("psbt two non-0x04 inputs asking one W position to sign twice", B_w4, B_w4, False, "request",
             lambda rq, rs: [r.update(hash_type=0x00) for r in rq])
    add_psbt("psbt 0x04 request but 0x00 signature (request type changed)", B_s0, B_s0, False, "sig", req_ht(0x04))

    # ---- review round (appended): control block depth, and the own-input rule for hash type 0x04.
    # Fresh keys again; each base signs once.
    a_d2w = deep_address("deep-w")
    B_d2w = make_base("deep-address-depth2-w", [(a_d2w, "W", 0x00, 0, "sign")])
    a_d2e = deep_address("deep-e")
    B_d2e = make_base("deep-address-depth2-e", [(a_d2e, "E", 0x00, 0, "sign")])
    a_w3 = address("tw-w-three-inputs")
    B_w3 = make_base("tw-w-three-inputs", [(a_w3, "W", 0x04, 0, "sign"), (a_w3, "W", 0x04, 0, "follow"),
                                           (a_w3, "W", 0x04, 0, "follow")])

    def e_vec(name, B, ok, reason=None, **kw):
        r, f = B["request"][0], B["response"][0]
        a = {"q": r["q"].hex(), "req_hash_type": r["hash_type"], "tx": serialize_tx(B["tx"]).hex(),
             "spent_outputs": spent_json(B["spent"]), "input_index": 0, "control": f["CONTROL"].hex(),
             "sig": f["E_SIG"].hex()}
        a.update(kw)
        add(name, B["name"], "e", a, ok, reason)

    w_vec("w honest depth-2 address with expected_depth 2", B_d2w, True, expected_depth=2)
    w_vec("w depth-2 control block with the default expected depth", B_d2w, False, "control: depth 2, want 1")
    w_vec("w depth-1 control block with expected_depth 2", B_s0, False, "control: depth 1, want 2", expected_depth=2)
    w_vec("w depth-2 control block with expected_depth 3", B_d2w, False, "control: depth 2, want 3", expected_depth=3)
    e_vec("e honest depth-2 address with expected_depth 2", B_d2e, True, expected_depth=2)
    e_vec("e depth-2 control block with the default expected depth", B_d2e, False, "control: depth 2, want 1")
    e_vec("e depth-1 control block with expected_depth 2", B_e, False, "control: depth 1, want 2", expected_depth=2)
    add_psbt("psbt honest depth-2 W address (request carries depth 2)", B_d2w, B_d2w, True)
    add_psbt("psbt honest depth-2 E address (request carries depth 2)", B_d2e, B_d2e, True)
    add_psbt("psbt depth-2 W address requested at the default depth", B_d2w, B_d2w, False, "control: depth 2, want 1",
             lambda rq, rs: rq[0].pop("depth"))
    add_psbt("psbt depth-2 E address requested at the default depth", B_d2e, B_d2e, False, "control: depth 2, want 1",
             lambda rq, rs: rq[0].pop("depth"))
    add_psbt("psbt depth-1 address requested at depth 2", B_s0, B_s0, False, "control: depth 1, want 2",
             lambda rq, rs: rq[0].update(depth=2))
    add_psbt("psbt honest three inputs at one q with hash type 0x04", B_w3, B_w3, True)
    # the request hides input 2, which spends q: the device would sign a 0x04 lead without being told it owns it
    def hide(i):
        def f(rq, rs):
            rq[i] = None
            rs[i] = {}
        return f
    add_psbt("psbt 0x04 lead with an own input missing the QOP derivation field (last input)", B_w3, B_w3, False,
             "derivation field", hide(2))
    add_psbt("psbt 0x04 lead with an own input missing the QOP derivation field (middle input)", B_w3, B_w3, False,
             "derivation field", hide(1))
    add_psbt("psbt 0x04 two programs, one own input of the second hidden", B_mix, B_mix, False, "derivation field",
             hide(3))

    # ---- dated form (wallet spec section 4 rule 5, last bullet): PSBT_IN_QOP_DAY asks, PSBT_IN_QOP_DATED answers.
    # Every dated base has its own address, so every key (day, era, certificate) signs exactly once. The counter failures are
    # bases whose certificate or era key signed once with a counter that is not the smallest. The other failures reuse the
    # honest base's bytes or alter the request.
    DAY = 5

    def dated_base(tag, cert_nth=0, era_nth=0):
        a = address(tag, 2)
        a = Address(a.sk, a.seed, 2, True, cert_nth, era_nth)
        tx = mk_tx(tag, 1)
        spent = [(50000, a.spk)]
        m = message_for(tx, spent, 0, 0x00, None)
        sig, dp, es, ep, cs, path, ctrl = a.dated_witness(m, 0, DAY, 0x00)
        signed = copy.deepcopy(tx)
        signed.witnesses[0] = [sig, dp, es, ep, cs, path, ctrl]
        assert validate_tx(signed, spent, scripts=False)["valid"]
        bases[tag] = {"tx": serialize_tx(signed).hex(), "spent_outputs": spent_json(spent),
                      "keys": [[a.q.hex(), "dated:%d" % DAY, m.hex()]]}
        return {"name": tag, "tx": tx, "spent": spent,
                "request": [{"q": a.q, "h": 2, "leaf": "W", "j": 0, "hash_type": 0x00, "day": DAY}],
                "response": [{"W_SIG": sig, "TREE_PATH": path, "CONTROL": ctrl, "DATED": dp + es + ep + cs}], "addr": a}

    B_dt = dated_base("dated-form")
    add_psbt("psbt honest dated response", B_dt, B_dt, True)
    ddp_all = B_dt["response"][0]["DATED"]

    def set_resp(**kv):
        return lambda rq, rs: rs[0].update(kv)
    add_psbt("psbt dated response, requested day differs (day + 1)", B_dt, B_dt, False, "day",
             lambda rq, rs: rq[0].update(day=DAY + 1))
    add_psbt("psbt dated response, requested day in the next era", B_dt, B_dt, False, "day",
             lambda rq, rs: rq[0].update(day=DAY + (1 << 14)))
    ordinary_path = tree_path(B_dt["addr"].seed, B_dt["addr"].c_w, 2, 0, True)
    add_psbt("psbt dated response, path at an ordinary position instead of the last", B_dt, B_dt, False, "last position",
             set_resp(TREE_PATH=ordinary_path))
    add_psbt("psbt dated response, W_SIG missing", B_dt, B_dt, False, "fields: missing", lambda rq, rs: rs[0].pop("W_SIG"))
    add_psbt("psbt dated response, DATED missing", B_dt, B_dt, False, "fields: missing", lambda rq, rs: rs[0].pop("DATED"))
    add_psbt("psbt DATED field on a response to a request without a day", B_dt, B_dt, False, "fields: unexpected",
             lambda rq, rs: rq[0].pop("day"))
    add_psbt("psbt dated response, DATED 987 bytes", B_dt, B_dt, False, "length", set_resp(DATED=ddp_all[:-1]))
    add_psbt("psbt dated response, era and certificate signatures swapped", B_dt, B_dt, False, "consensus",
             set_resp(DATED=ddp_all[:228] + ddp_all[722:] + ddp_all[494:722] + ddp_all[228:494]))
    B_dc = dated_base("dated-form-cert-counter", cert_nth=1)
    add_psbt("psbt dated response, certificate signature with a counter that is not the smallest", B_dc, B_dc, False,
             "certificate signature not minimal")
    B_de = dated_base("dated-form-era-counter", era_nth=1)
    add_psbt("psbt dated response, era signature with a counter that is not the smallest", B_de, B_de, False,
             "era signature not minimal")

    out = {"description": "Host check vectors for qop_host.py. fn: w -> check_w_response, e -> check_e_response, "
                          "psbt -> check_psbt_response. For psbt, expected.e_exposed lists the q values qop_host.e_exposed "
                          "must return, the addresses the round leaves E-exposed whether or not the response passes. "
                          "base names a case in bases whose signed tx passes qop_ref consensus. Each W key and position signs "
                          "once.",
           "bases": bases, "vectors": vectors}
    with open(os.path.join(VEC, "host_vectors.json"), "w") as f:
        json.dump(out, f, indent=1)
    from qop_sign import VIOLATIONS
    for v_ in VIOLATIONS:
        print("FAIL signer audit: " + v_)
    assert not VIOLATIONS, "a key signed twice"
    print("wrote %d vectors, %d bases" % (len(vectors), len(bases)))


if __name__ == "__main__":
    run()
