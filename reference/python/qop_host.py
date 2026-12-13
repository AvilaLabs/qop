"""Coordinator's host check for P2QOP responses (bip/qop-wallet.md section 4 rule 5, analysis/proofs.md section 9).

The host chose the position and the hash type, computes m from its own copy of the transaction, and builds every
witness itself. Consensus checks and message computation come from qop_ref; nothing is re-implemented here.
Not for production."""
import copy

from qop_ref import (Fail, check_input, validate_tx, message_for, tagged_hash, be32, be16, is_v)

W_FIELDS = ("CONTROL", "W_SIG", "TREE_PATH")
E_FIELDS = ("CONTROL", "E_SIG")


def _stripped(tx):
    """Host copy of tx with every witness empty, so no annex can enter m."""
    t = copy.deepcopy(tx)
    t.witnesses = [[] for _ in tx.inputs]
    return t


def _control_ok(control, version):
    """Control block structure and leaf version. 'reaches q' is settled by the consensus check."""
    if not isinstance(control, bytes) or len(control) % 32 != 1 or not 33 <= len(control) <= 1 + 32 * 128:
        return "control: bad length"
    if control[0] & 1 == 0 or control[0] & 0xFE != version:
        return "control: leaf version 0x%02x, want 0x%02x" % (control[0] & 0xFE, version)
    return None


def _consensus(q, tx, spent_outputs, idx, witness):
    """Consensus check of one input (qop_ref.check_input) on the host's stripped tx. Returns (reason or None)."""
    if idx >= len(tx.inputs) or len(spent_outputs) != len(tx.inputs):
        return "consensus: input index or spent outputs mismatch"
    if not (isinstance(q, bytes) and len(q) == 32) or spent_outputs[idx][1] != b"\x53\x20" + q:
        return "q: input does not spend q"
    t = _stripped(tx)
    t.witnesses[idx] = witness
    try:
        check_input(t, spent_outputs, idx, scripts=False)
    except Fail as f:
        if "commitment mismatch" in str(f):
            return "control: does not reach q"
        return "consensus: %s" % f
    except Exception as e:  # malformed host or device data must reject, never crash
        return "consensus: %r" % (e,)
    return None


def check_w_response(q, h, req_j, req_hash_type, tx, spent_outputs, input_index, control, sig, path):
    """Wallet-spec section 4 rule 5, in the order listed there. Returns (True, None) or (False, reason)."""
    if not isinstance(h, int) or not 0 <= h <= 24:
        return False, "request: bad h"
    r = _control_ok(control, 0xE4)
    if r:
        return False, r
    if not isinstance(sig, bytes):
        return False, "sig: not bytes"
    if req_hash_type == 0x00:
        if len(sig) != 266:
            return False, "sig: length %d, want 266 for hash type 0x00" % len(sig)
    elif len(sig) != 267 or sig[-1] != req_hash_type:
        return False, "sig: want 267 bytes ending in 0x%02x" % req_hash_type
    if h > 0:
        if not isinstance(path, bytes) or len(path) != 4 + 16 * h:
            return False, "path: length, want %d" % (4 + 16 * h)
        if path[0:4] != be32(req_j):
            return False, "path: position is not the requested j"
    elif path:
        return False, "path: present for a single-form key"
    wit = [sig, control] if h == 0 else [sig, path, control]
    r = _consensus(q, tx, spent_outputs, input_index, wit)
    if r:
        return False, r
    # Consensus passed, so tx and spent_outputs are well formed for message_for.
    try:
        m = message_for(_stripped(tx), spent_outputs, input_index, req_hash_type, None)
    except Fail as f:
        return False, "consensus: %s" % f
    pt = tagged_hash("QOP/seed", control[1:])[:16]
    ps = pt if h == 0 else tagged_hash("QOP/seed", control[1:] + be32(req_j))[:16]
    rho, ctr = sig[0:8], int.from_bytes(sig[8:10], "big")
    for k in range(ctr):
        if sum(tagged_hash("QOP/digits", ps + rho + m + be16(k))[:16]) == 2040:
            return False, "counter: not minimal, counter %d already works" % k
    return True, None


def check_e_response(q, req_hash_type, tx, spent_outputs, input_index, control, sig):
    """E analogue: leaf version 0xe2, 64 or 65 byte signature ending in the requested type, consensus check."""
    r = _control_ok(control, 0xE2)
    if r:
        return False, r
    if not isinstance(sig, bytes):
        return False, "sig: not bytes"
    if req_hash_type == 0x00:
        if len(sig) != 64:
            return False, "sig: length %d, want 64 for hash type 0x00" % len(sig)
    elif len(sig) != 65 or sig[-1] != req_hash_type:
        return False, "sig: want 65 bytes ending in 0x%02x" % req_hash_type
    r = _consensus(q, tx, spent_outputs, input_index, [sig, control])
    return (False, r) if r else (True, None)


def build_witness(leaf, h, control=None, sig=None, path=None, follower=False):
    """Consensus order, no annex. Follower: [0x04]. E: [sig, control]. W single: [sig, control]. W tree: [sig, path, control]."""
    if follower:
        return [b"\x04"]
    if leaf == "E" or h == 0:
        return [sig, control]
    return [sig, path, control]


def _roles(request):
    """Per input: None (not ours), 'plain', 'lead' or 'follower'. Raises ValueError on an inconsistent request."""
    n = len(request)
    roles = [None] * n
    by_q = {}
    for i, rq in enumerate(request):
        if rq is not None:
            by_q.setdefault(rq["q"], []).append(i)
    for q, idxs in by_q.items():
        types = {request[i]["hash_type"] for i in idxs}
        if 0x04 in types:
            if types != {0x04} or len({request[i]["leaf"] for i in idxs}) != 1:
                raise ValueError("a q with hash type 0x04 needs one leaf and 0x04 on every input")
            roles[idxs[0]] = "lead"
            for i in idxs[1:]:
                roles[i] = "follower"
        else:
            keys = [(request[i]["leaf"], request[i]["j"] if request[i]["h"] else 0) for i in idxs
                    if request[i]["leaf"] == "W"]
            if len(set(keys)) != len(keys):
                raise ValueError("two inputs at one q ask the same W position to sign again")
            for i in idxs:
                roles[i] = "plain"
    return roles


def _expected_fields(rq, role):
    if role == "follower":
        return {"FOLLOWER"}
    if rq["leaf"] == "E":
        return set(E_FIELDS)
    return {"CONTROL", "W_SIG"} | ({"TREE_PATH"} if rq["h"] > 0 else set())


def check_psbt_response(request, response, tx, spent_outputs):
    """request: per input None or {q, h, leaf 'W'|'E', j, hash_type}. response: per input {field name: bytes}
    with names CONTROL, W_SIG, TREE_PATH, E_SIG, FOLLOWER. tx, spent_outputs: the host's own copy.
    Accepts only the requested fields; any other field is a rejection. Returns (True, None) or (False, reason)."""
    n = len(tx.inputs)
    if len(request) != n or len(response) != n or len(spent_outputs) != n:
        return False, "request: length mismatch"
    try:
        roles = _roles(request)
    except ValueError as e:
        return False, "request: %s" % e
    for i in range(n):
        rq, got = request[i], response[i]
        if rq is None:
            if got:
                return False, "in%d: fields: input not requested, got %s" % (i, sorted(got))
            continue
        if rq["leaf"] not in ("W", "E") or not is_v(spent_outputs[i][1], 0x53) or spent_outputs[i][1][2:] != rq["q"]:
            return False, "in%d: request: input does not spend q" % i
        want = _expected_fields(rq, roles[i])
        if set(got) - want:
            return False, "in%d: fields: unexpected %s" % (i, sorted(set(got) - want))
        if want - set(got):
            return False, "in%d: fields: missing %s" % (i, sorted(want - set(got)))
        if not all(isinstance(v, bytes) for v in got.values()):
            return False, "in%d: fields: value not bytes" % i
        if roles[i] == "follower":
            if got["FOLLOWER"] != b"":
                return False, "in%d: follower: value not empty" % i
            continue
        if rq["leaf"] == "E":
            ok, why = check_e_response(rq["q"], rq["hash_type"], tx, spent_outputs, i, got["CONTROL"], got["E_SIG"])
        else:
            ok, why = check_w_response(rq["q"], rq["h"], rq["j"], rq["hash_type"], tx, spent_outputs, i,
                                       got["CONTROL"], got["W_SIG"], got.get("TREE_PATH"))
        if not ok:
            return False, "in%d: %s" % (i, why)
    ft, why = finalize(request, response, tx, spent_outputs, _checked=True)
    if ft is None:
        return False, "final: %s" % why
    return True, None


def finalize(request, response, tx, spent_outputs, _checked=False):
    """Build every witness on the host's tx and run the whole-transaction consensus check (sections 2 to 5).
    Returns (tx, None) or (None, reason). Runs check_psbt_response first unless it is the caller."""
    if not _checked:
        ok, why = check_psbt_response(request, response, tx, spent_outputs)
        if not ok:
            return None, why
    roles = _roles(request)
    t = copy.deepcopy(tx)
    for i, rq in enumerate(request):
        if rq is None:
            continue
        got = response[i]
        if roles[i] == "follower":
            t.witnesses[i] = build_witness(rq["leaf"], rq["h"], follower=True)
        elif rq["leaf"] == "E":
            t.witnesses[i] = build_witness("E", 0, got["CONTROL"], got["E_SIG"])
        else:
            t.witnesses[i] = build_witness("W", rq["h"], got["CONTROL"], got["W_SIG"], got.get("TREE_PATH"))
    res = validate_tx(t, spent_outputs, scripts=False)
    if not res["valid"]:
        return None, "%s %s" % (res["inputs"], res["tx_rule"])
    return t, None
