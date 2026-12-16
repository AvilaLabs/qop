"""Tests for qop_host against host_vectors.json (made by host_vectors.py). Nothing here signs: every signature comes
from the vector file, so no W key or position signs more than once."""
import json
import os
import sys

from qop_ref import parse_tx, validate_tx, message_for, check_input
import qop_host as host

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "..", "vectors")
V = json.load(open(os.path.join(VEC, "host_vectors.json")))
fails = []
total = 0


def check(name, cond, detail=""):
    global total
    total += 1
    if not cond:
        fails.append(name)
        print("FAIL " + name + (" -> %s" % (detail,) if detail != "" else ""))


def spent_of(lst):
    return [(o["amount"], bytes.fromhex(o["script_pubkey"])) for o in lst]


def hb(x):
    return None if x is None else bytes.fromhex(x)


def run_vector(v):
    a = v["args"]
    tx, spent = parse_tx(bytes.fromhex(a["tx"])), spent_of(a["spent_outputs"])
    if v["fn"] == "w":
        return host.check_w_response(bytes.fromhex(a["q"]), a["h"], a["req_j"], a["req_hash_type"], tx, spent,
                                     a["input_index"], bytes.fromhex(a["control"]), bytes.fromhex(a["sig"]),
                                     hb(a["path"]), a.get("expected_depth", 1))
    if v["fn"] == "e":
        return host.check_e_response(bytes.fromhex(a["q"]), a["req_hash_type"], tx, spent, a["input_index"],
                                     bytes.fromhex(a["control"]), bytes.fromhex(a["sig"]), a.get("expected_depth", 1))
    request = [None if r is None else dict(r, q=bytes.fromhex(r["q"])) for r in a["request"]]
    response = [{k: bytes.fromhex(x) for k, x in f.items()} for f in a["response"]]
    return host.check_psbt_response(request, response, tx, spent)


def vm_ok_w(vm):
    ws = [v for v in vm.values() if v["fn"] == "psbt" and v["expected"]["ok"]
          and all(r is None or r["leaf"] == "W" for r in v["args"]["request"])]
    return len(ws) > 3 and all(v["expected"]["e_exposed"] == [] for v in ws)


def main():
    # every base's honest signatures pass qop_ref consensus
    for name, b in V["bases"].items():
        res = validate_tx(parse_tx(bytes.fromhex(b["tx"])), spent_of(b["spent_outputs"]), scripts=False)
        check("base consensus " + name, res["valid"], res)
    # no W key and position signs two messages across the bases made for this file
    seen = {}
    for name, b in V["bases"].items():
        for q, j, m in b["keys"] or []:
            check("one message per key %s %s" % (q[:8], j), seen.setdefault((q, j), m) == m)
            seen[(q, j)] = m
    n_keys = sum(len(b["keys"] or []) for b in V["bases"].values())
    check("each (q, j) appears once", len(seen) == n_keys, (len(seen), n_keys))

    # every vector gives the expected result and reason
    n_ok = n_bad = 0
    for v in V["vectors"]:
        ok, why = run_vector(v)
        e = v["expected"]
        good = ok == e["ok"] and (e["ok"] and why is None or (not e["ok"] and e["reason"] in why))
        check("vector " + v["name"], good, (ok, why, e))
        check("base known for " + v["name"], v["base"] in V["bases"])
        if v["fn"] == "psbt":
            a = v["args"]
            request = [None if r is None else dict(r, q=bytes.fromhex(r["q"])) for r in a["request"]]
            response = [{k: bytes.fromhex(x) for k, x in f.items()} for f in a["response"]]
            got = [q.hex() for q in host.e_exposed(request, response, spent_of(a["spent_outputs"]))]
            check("e_exposed " + v["name"], got == e["e_exposed"], (got, e["e_exposed"]))
        n_ok += ok
        n_bad += not ok
        if e["ok"]:
            # honest psbt response finalizes and passes consensus with the host's own witnesses
            if v["fn"] == "psbt":
                a = v["args"]
                request = [None if r is None else dict(r, q=bytes.fromhex(r["q"])) for r in a["request"]]
                response = [{k: bytes.fromhex(x) for k, x in f.items()} for f in a["response"]]
                tx, spent = parse_tx(bytes.fromhex(a["tx"])), spent_of(a["spent_outputs"])
                ft, why = host.finalize(request, response, tx, spent)
                check("finalize " + v["name"], ft is not None, why)
                if ft is not None:
                    check("finalize consensus " + v["name"], validate_tx(ft, spent, scripts=False)["valid"])
                    # the host's witnesses equal the signed base's witnesses on the requested inputs
                    bt = parse_tx(bytes.fromhex(V["bases"][v["base"]]["tx"]))
                    check("finalize equals base witnesses " + v["name"], ft.witnesses == bt.witnesses)
    check("vector mix has both outcomes", n_ok > 10 and n_bad > 40, (n_ok, n_bad))
    # an E control block that leaves the device exposes the address even when the response is rejected
    vm = {v["name"]: v for v in V["vectors"]}
    check("E_SIG missing: rejected, address still E-exposed",
          not vm["psbt E_SIG missing"]["expected"]["ok"] and vm["psbt E_SIG missing"]["expected"]["e_exposed"]
          == [r["q"] for r in vm["psbt E_SIG missing"]["args"]["request"] if r is not None])
    check("E control block on a W request: rejected, address E-exposed",
          not vm["psbt E control block (0xe2) when W requested"]["expected"]["ok"]
          and len(vm["psbt E control block (0xe2) when W requested"]["expected"]["e_exposed"]) == 1)
    check("honest W response exposes nothing", vm_ok_w(vm))
    check("clean refusal of an E request clears the pending mark",
          vm["psbt E request refused cleanly (no fields)"]["expected"]["e_exposed"] == [])
    ve = vm["psbt E_SIG missing"]["args"]
    rq_e = [None if r is None else dict(r, q=bytes.fromhex(r["q"])) for r in ve["request"]]
    check("no answer to an E request leaves it exposed",
          [q.hex() for q in host.e_exposed(rq_e, None, spent_of(ve["spent_outputs"]))]
          == [r["q"] for r in ve["request"] if r is not None])

    # build_witness order
    check("witness E", host.build_witness("E", 0, b"c", b"s") == [b"s", b"c"])
    check("witness W tree", host.build_witness("W", 2, b"c", b"s", b"p") == [b"s", b"p", b"c"])
    check("witness follower", host.build_witness("W", 1, follower=True) == [b"\x04"])

    # the host strips annexes: a host tx carrying an annex witness gives the same m as one without
    b = V["bases"]["w-h1-j0-0x00"]
    signed = parse_tx(bytes.fromhex(b["tx"]))
    spent = spent_of(b["spent_outputs"])
    sig, path, c = signed.witnesses[0]
    q = spent[0][1][2:]
    ok, why = host.check_w_response(q, 1, 0, 0x00, signed, spent, 0, c, sig, path)
    check("host ignores witness data of the tx it is handed (signed tx accepted)", ok, why)
    annexed = parse_tx(bytes.fromhex(b["tx"]))
    annexed.witnesses[0] = [sig, path, c, b"\x50annex"]
    ok, why = host.check_w_response(q, 1, 0, 0x00, annexed, spent, 0, c, sig, path)
    check("host drops an annex on its own copy", ok, why)

    # device rule for hash type 0x04: every input spending OP_3 q
    qq = bytes.fromhex(V["bases"]["tw-w-three-inputs"]["spent_outputs"][0]["script_pubkey"])[2:]
    foreign = b"\x00\x14" + b"\x09" * 20
    ins = [b"\x53\x20" + qq, foreign, b"\x53\x20" + b"\x01" * 32, b"\x53\x20" + qq, b"\x51\x20" + qq]
    check("own inputs: bare spks", host.own_inputs_for_txwide(ins, qq) == [0, 3])
    check("own inputs: dicts", host.own_inputs_for_txwide([{"spk": x} for x in ins], qq) == [0, 3])
    check("own inputs: none", host.own_inputs_for_txwide(ins, b"\x02" * 32) == [])
    check("own inputs: v1 program of the same bytes is not ours", host.own_inputs_for_txwide(ins[4:], qq) == [])
    bt = V["bases"]["tw-w-three-inputs"]
    check("own inputs: three-input base", host.own_inputs_for_txwide(
        [spk for _, spk in spent_of(bt["spent_outputs"])], qq) == [0, 1, 2])

    # host-side check agrees with consensus on the honest base
    check("consensus agrees", check_input(signed, spent, 0, scripts=False)[0] == "ok")

    print("TOTAL %d/%d passed (%d vectors, %d bases)" % (total - len(fails), total, len(V["vectors"]), len(V["bases"])))
    return not fails


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
