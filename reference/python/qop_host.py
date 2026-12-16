"""Coordinator's host check for P2QOP responses (bip/qop-wallet.md section 4 rule 5, analysis/proofs.md section 9).

The host chose the position and the hash type, computes m from its own copy of the transaction, and builds every
witness itself. Consensus checks and message computation come from qop_ref; nothing is re-implemented here.
Not for production."""
import copy

from qop_ref import (Fail, check_input, validate_tx, message_for, tagged_hash, be32, be16, is_v, dated_walk, DATED_H)

W_FIELDS = ("CONTROL", "W_SIG", "TREE_PATH")
E_FIELDS = ("CONTROL", "E_SIG")


def _stripped(tx):
    """Host copy of tx with every witness empty, so no annex can enter m."""
    t = copy.deepcopy(tx)
    t.witnesses = [[] for _ in tx.inputs]
    return t


def _control_ok(control, version, expected_depth=1):
    """Control block structure, leaf version and depth. 'reaches q' is settled by the consensus check.

    The host knows the shape of the address it asked for, so any other depth is a rejection, though consensus would
    accept more. W and others: 1 + 32 * depth bytes. E (bip/qop.md section 3.1): depth 1 is the 33-byte pair form, any
    other depth d is the tree form of 17 + 32 * d bytes."""
    if not isinstance(control, bytes) or len(control) < 17:
        return "control: bad length"
    if control[0] & 0xFE == 0xE2 and version == 0xE2:
        if len(control) == 33:
            depth = 1
        elif (len(control) - 17) % 32 == 0 and (len(control) - 17) // 32 <= 127:
            depth = (len(control) - 17) // 32
        else:
            return "control: bad length"
        if depth != expected_depth or (expected_depth == 1 and len(control) != 33):
            return "control: depth %d, want %d" % (depth, expected_depth)
    else:
        if len(control) % 32 != 1 or not 33 <= len(control) <= 1 + 32 * 128:
            return "control: bad length"
        if (len(control) - 1) // 32 != expected_depth:
            return "control: depth %d, want %d" % ((len(control) - 1) // 32, expected_depth)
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


def check_w_response(q, h, req_j, req_hash_type, tx, spent_outputs, input_index, control, sig, path, expected_depth=1):
    """Wallet-spec section 4 rule 5, in the order listed there. Returns (True, None) or (False, reason).
    expected_depth: control block depth of the requested address (default 1, the default [E, W] address)."""
    if not isinstance(h, int) or not 1 <= h <= 24:       # the single form (h = 0) is gone
        return False, "request: bad h"
    r = _control_ok(control, 0xE4, expected_depth)
    if r:
        return False, r
    if not isinstance(sig, bytes):
        return False, "sig: not bytes"
    if req_hash_type == 0x00:
        if len(sig) != 266:
            return False, "sig: length %d, want 266 for hash type 0x00" % len(sig)
    elif len(sig) != 267 or sig[-1] != req_hash_type:
        return False, "sig: want 267 bytes ending in 0x%02x" % req_hash_type
    if not isinstance(path, bytes) or len(path) != 4 + 16 * h:
        return False, "path: length, want %d" % (4 + 16 * h)
    if path[0:4] != be32(req_j):
        return False, "path: position is not the requested j"
    wit = [sig, path, control]
    r = _consensus(q, tx, spent_outputs, input_index, wit)
    if r:
        return False, r
    # Consensus passed, so tx and spent_outputs are well formed for message_for.
    try:
        m = message_for(_stripped(tx), spent_outputs, input_index, req_hash_type, None)
    except Fail as f:
        return False, "consensus: %s" % f
    pt = tagged_hash("QOP/seed", control[1:])[:16]
    ps = tagged_hash("QOP/seed", control[1:] + be32(req_j))[:16]
    rho, ctr = sig[0:8], int.from_bytes(sig[8:10], "big")
    for k in range(ctr):
        if sum(tagged_hash("QOP/digits", ps + rho + m + be16(k))[:16]) == 2040:
            return False, "counter: not minimal, counter %d already works" % k
    return True, None


def split_dated(blob):
    """PSBT_IN_QOP_DATED: dpath || esig || epath || csig (228 + 266 + 228 + 266 bytes)."""
    if not isinstance(blob, bytes) or len(blob) != 228 + 266 + 228 + 266:
        return None
    return blob[:228], blob[228:494], blob[494:722], blob[722:]


def check_dated_response(q, h, req_day, req_hash_type, tx, spent_outputs, input_index, control, sig, path, blob, expected_depth=1):
    """Wallet-spec section 4 rule 5, dated bullet: dpath and epath encode the requested day, the path is the address's last
    position (so the key is the certificate key), the witness passes consensus, and each of the three signatures uses the
    smallest valid counter. Returns (True, None) or (False, reason)."""
    if not isinstance(h, int) or not 1 <= h <= 24:
        return False, "request: bad h"
    if not isinstance(req_day, int) or not 0 <= req_day < 1 << (2 * DATED_H):
        return False, "request: bad day"
    r = _control_ok(control, 0xE4, expected_depth)
    if r:
        return False, r
    if not isinstance(sig, bytes):
        return False, "sig: not bytes"
    if req_hash_type == 0x00:
        if len(sig) != 266:
            return False, "sig: length %d, want 266 for hash type 0x00" % len(sig)
    elif len(sig) != 267 or sig[-1] != req_hash_type:
        return False, "sig: want 267 bytes ending in 0x%02x" % req_hash_type
    parts = split_dated(blob)
    if parts is None:
        return False, "dated: length, want 988"
    dpath, esig, epath, csig = parts
    if not isinstance(path, bytes) or len(path) != 4 + 16 * h:
        return False, "path: length, want %d" % (4 + 16 * h)
    if path[0:4] != be32((1 << h) - 1):
        return False, "path: not the last position (the certificate key)"
    if dpath[0:4] != be32(req_day & ((1 << DATED_H) - 1)) or epath[0:4] != be32(req_day >> DATED_H):
        return False, "day: dpath and epath do not encode the requested day"
    wit = [sig, dpath, esig, epath, csig, path, control]
    r = _consensus(q, tx, spent_outputs, input_index, wit)
    if r:
        return False, r
    try:
        _, _, _, checks = dated_walk(wit[:-1], control, _stripped(tx), spent_outputs, input_index, None)
    except Fail as f:
        return False, "consensus: %s" % f
    for name, (ps, m, body) in zip(("day", "era", "certificate"), checks):
        rho, ctr = body[0:8], int.from_bytes(body[8:10], "big")
        for k in range(ctr):
            if sum(tagged_hash("QOP/digits", ps + rho + m + be16(k))[:16]) == 2040:
                return False, "counter: %s signature not minimal, counter %d already works" % (name, k)
    return True, None


def check_e_response(q, req_hash_type, tx, spent_outputs, input_index, control, sig, expected_depth=1):
    """E analogue: leaf version 0xe2, expected depth, 64 or 65 byte signature ending in the requested type, consensus
    check."""
    r = _control_ok(control, 0xE2, expected_depth)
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


def own_inputs_for_txwide(psbt_inputs, q):
    """Device rule for hash type 0x04: every input index whose spent scriptPubKey is OP_3 <q>. psbt_inputs: one entry per
    input, either the spent scriptPubKey bytes or a dict with the key "spk".

    The transaction-wide message commits to the whole transaction and one lead covers every input of q, so a device
    that signs 0x04 for q must see all of them. The host's request must carry the QOP derivation field on each of
    these inputs; one it left out is an own input the request hid."""
    want = b"\x53\x20" + q
    return [i for i, e in enumerate(psbt_inputs) if (e["spk"] if isinstance(e, dict) else e) == want]


def build_dated_witness(control, sig, path, blob):
    """Dated form: [sig, dpath, esig, epath, csig, path, control]."""
    dpath, esig, epath, csig = split_dated(blob)
    return [sig, dpath, esig, epath, csig, path, control]


def build_witness(leaf, h, control=None, sig=None, path=None, follower=False):
    """Consensus order, no annex. Follower: [0x04]. E: [sig, control]. W (tree form): [sig, path, control]."""
    if follower:
        return [b"\x04"]
    if leaf == "E":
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
            keys = [(request[i]["leaf"], ("day", request[i]["day"]) if request[i].get("day") is not None else request[i]["j"])
                    for i in idxs if request[i]["leaf"] == "W"]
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
    return {"CONTROL", "W_SIG", "TREE_PATH"} | ({"DATED"} if rq.get("day") is not None else set())


def check_psbt_response(request, response, tx, spent_outputs):
    """request: per input None or {q, h, leaf 'W'|'E', j, hash_type, optional depth (default 1)}. response: per input {field name: bytes}
    with names CONTROL, W_SIG, TREE_PATH, DATED, E_SIG, FOLLOWER. A request with "day" asks for the dated form. tx, spent_outputs: the host's own copy.
    Accepts only the requested fields; any other field is a rejection. Returns (True, None) or (False, reason)."""
    n = len(tx.inputs)
    if len(request) != n or len(response) != n or len(spent_outputs) != n:
        return False, "request: length mismatch"
    try:
        roles = _roles(request)
    except ValueError as e:
        return False, "request: %s" % e
    for rq in request:
        if rq is not None and rq["hash_type"] == 0x04:
            for i in own_inputs_for_txwide([{"spk": spk} for _, spk in spent_outputs], rq["q"]):
                if request[i] is None:
                    return False, "in%d: request: input spends q with hash type 0x04 but carries no QOP derivation field" % i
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
            ok, why = check_e_response(rq["q"], rq["hash_type"], tx, spent_outputs, i, got["CONTROL"], got["E_SIG"],
                                       rq.get("depth", 1))
        elif rq.get("day") is not None:
            ok, why = check_dated_response(rq["q"], rq["h"], rq["day"], rq["hash_type"], tx, spent_outputs, i, got["CONTROL"],
                                           got["W_SIG"], got["TREE_PATH"], got["DATED"], rq.get("depth", 1))
        else:
            ok, why = check_w_response(rq["q"], rq["h"], rq["j"], rq["hash_type"], tx, spent_outputs, i,
                                       got["CONTROL"], got["W_SIG"], got.get("TREE_PATH"), rq.get("depth", 1))
        if not ok:
            return False, "in%d: %s" % (i, why)
    ft, why = finalize(request, response, tx, spent_outputs, _checked=True)
    if ft is None:
        return False, "final: %s" % why
    return True, None


def e_exposed(request, response, spent_outputs):
    """The addresses a PSBT round leaves E-exposed (bip/qop-wallet.md section 4 rule 8), whatever check_psbt_response
    returns. The host records each q it asks to sign through E as pending before it sends the request. response is None
    when no answer came (a crash or a timeout); that leaves every pending q exposed. A clean refusal, a response with no
    field on any input, clears them. Any other response exposes every pending q, and also the address of each input whose
    response carries a control block with E's leaf version (first byte 0xe3), since that holds the gate. An input's
    address is the q of its request, or for an input not requested, the program of a version 3 spent output.
    Returns the q values, sorted."""
    if response is not None and not any(response):
        return []
    out = set()
    for i, rq in enumerate(request):
        got = response[i] if response is not None and i < len(response) and isinstance(response[i], dict) else {}
        spk = spent_outputs[i][1] if i < len(spent_outputs) else b""
        q = rq["q"] if rq is not None else (spk[2:] if is_v(spk, 0x53) else None)
        if q is None:
            continue
        c = got.get("CONTROL")
        if (rq is not None and rq["leaf"] == "E") or (isinstance(c, bytes) and c[:1] == b"\xe3"):
            out.add(q)
    return sorted(out)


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
        elif rq.get("day") is not None:
            t.witnesses[i] = build_dated_witness(got["CONTROL"], got["W_SIG"], got["TREE_PATH"], got["DATED"])
        else:
            t.witnesses[i] = build_witness("W", rq["h"], got["CONTROL"], got["W_SIG"], got.get("TREE_PATH"))
    res = validate_tx(t, spent_outputs, scripts=False)
    if not res["valid"]:
        return None, "%s %s" % (res["inputs"], res["tx_rule"])
    return t, None
