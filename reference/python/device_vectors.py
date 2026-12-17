#!/usr/bin/env python3
"""Writes device_vectors.json for qop_device: real mainnet headers and the negative cases built from them.

The headers come from a local Bitcoin Core node through two read-only RPCs, getblockhash and getblockheader (raw hex), against the
default datadir, or the bitcoin-cli arguments in the environment variable QOP_BITCOIN_CLI_ARGS (for example
"-rpcport=8332 -datadir=/path/to/datadir"). The output is deterministic: it depends only on the chain, and test_device.py reads the file alone, with no node.

Positive runs (each begins at a checkpoint built from real headers):
  A  979,700 -> 979,900, across the retarget at 979,776 (486 * 2016, difficulty -7.2%)
  B  689,442 -> 689,502, across the retarget at 689,472 (difficulty -27.9%, the July 2021 hashrate drop)
  C  683,394 -> 683,454, across the retarget at 683,424 (difficulty +21.5%)
Negative cases change one thing in A's real headers. Hashes in the file are in display order (as getblockhash prints them).

Chain proofs (for a device that takes no stream of headers): "chain" is 144 headers 979,757..979,900 (across the retarget at
979,776) with the coinbase of 979,757 and its branch; "chain_short" is the shortest run ending at 979,900 whose work is that of 36
blocks at the checkpoint's target; "sweep_chain" is the same from 979,800 (the coinbase and branch of "inclusion"), and
"sweep_chain_long" is 144 headers 979,800..979,943.

Inclusion: block 979,800 of run A, from getblock <hash> 2. The coinbase serialized without witness data, its witness reserved value,
the coinbase's merkle branch and, for three segwit transactions, the branch of the wtxid to the witness root, all built here from the
block's transaction list and checked against the header's merkle root and the coinbase's witness commitment. Branches, wtxids and
the coinbase are in the byte order the hash function takes (a header's prev field's order); block and txid are in display order."""
import json
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "..", "vectors")
sys.path.insert(0, HERE)
from qop_device import CHAIN_WORK_BLOCKS, MIN_CHAIN_HEADERS, decode_compact, sha256d, work_of  # noqa: E402

NODES = (["bitcoin-cli"] + os.environ.get("QOP_BITCOIN_CLI_ARGS", "").split(),)


def pick_node():
    for base in NODES:
        try:
            subprocess.check_output(base + ["getblockcount"], timeout=30, stderr=subprocess.DEVNULL)
            return base
        except (subprocess.SubprocessError, OSError):
            continue
    sys.exit("no Bitcoin Core node answers getblockcount; headers are not faked")


class Chain:
    def __init__(self):
        self.base = pick_node()
        self.cache = {}

    def raw(self, height):
        """The 80 header bytes and the block hash (display hex) at a height."""
        if height not in self.cache:
            h = subprocess.check_output(self.base + ["getblockhash", str(height)], timeout=60, text=True).strip()
            raw = bytes.fromhex(subprocess.check_output(self.base + ["getblockheader", h, "false"], timeout=60, text=True).strip())
            assert len(raw) == 80 and sha256d(raw)[::-1].hex() == h
            self.cache[height] = (raw, h)
        return self.cache[height]

    def time(self, height):
        return struct.unpack("<I", self.raw(height)[0][68:72])[0]

    def bits(self, height):
        return struct.unpack("<I", self.raw(height)[0][72:76])[0]


def merkle_levels(leaves):
    """Bitcoin's merkle tree (an odd level repeats its last node): the list of levels, leaves first, root last."""
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        if len(cur) % 2:
            cur = cur + [cur[-1]]
        levels.append([sha256d(cur[i] + cur[i + 1]) for i in range(0, len(cur), 2)])
    return levels


def merkle_branch(levels, index):
    out = []
    for lvl in levels[:-1]:
        lvl = lvl + [lvl[-1]] if len(lvl) % 2 else lvl
        out.append(lvl[index ^ 1])
        index >>= 1
    return out


def varint(n):
    assert n < 0xfd
    return bytes([n])


def rebuild_coinbase(cb):
    """A coinbase serialized without witness data, from getblock's JSON for it."""
    assert len(cb["vin"]) == 1 and "coinbase" in cb["vin"][0]
    script = bytes.fromhex(cb["vin"][0]["coinbase"])
    raw = struct.pack("<i", cb["version"]) + varint(1) + bytes(32) + b"\xff" * 4 + varint(len(script)) + script + struct.pack("<I", cb["vin"][0]["sequence"])
    raw += varint(len(cb["vout"]))
    for o in cb["vout"]:
        spk = bytes.fromhex(o["scriptPubKey"]["hex"])
        raw += struct.pack("<q", round(o["value"] * 100_000_000)) + varint(len(spk)) + spk
    return raw + struct.pack("<I", cb["locktime"])


def chain_proof(c, first, count=144):
    """A chain proof: `count` headers from height `first`, the first block's coinbase without witness data and its merkle branch."""
    h = c.raw(first)[1]
    blk = json.loads(subprocess.check_output(c.base + ["getblock", h, "2"], timeout=120, text=True))
    txids = [bytes.fromhex(t["txid"])[::-1] for t in blk["tx"]]
    levels = merkle_levels(txids)
    assert levels[-1][0] == bytes.fromhex(blk["merkleroot"])[::-1] == c.raw(first)[0][36:68]
    cb = rebuild_coinbase(blk["tx"][0])
    assert sha256d(cb) == txids[0]
    branch = [x.hex() for x in merkle_branch(levels, 0)]
    return {"first": first, "block": h, "headers": [c.raw(x)[0].hex() for x in range(first, first + count)], "coinbase": cb.hex(),
            "coinbase_branch": branch, "last_hash": c.raw(first + count - 1)[1]}


def inclusion(c, height, picks):
    """The proof pieces for block `height`: the coinbase without witness data and the branches. picks: transaction indices to prove."""
    h = subprocess.check_output(c.base + ["getblockhash", str(height)], timeout=60, text=True).strip()
    blk = json.loads(subprocess.check_output(c.base + ["getblock", h, "2"], timeout=120, text=True))
    assert blk["hash"] == h and blk["height"] == height and blk["nTx"] == len(blk["tx"])
    txs = blk["tx"]
    txids = [bytes.fromhex(t["txid"])[::-1] for t in txs]
    wtxids = [bytes(32)] + [bytes.fromhex(t["hash"])[::-1] for t in txs[1:]]
    tl, wl = merkle_levels(txids), merkle_levels(wtxids)
    assert tl[-1][0] == bytes.fromhex(blk["merkleroot"])[::-1] == c.raw(height)[0][36:68]
    cb = txs[0]
    raw = rebuild_coinbase(cb)
    assert sha256d(raw) == txids[0], "the rebuilt coinbase does not hash to its txid"
    reserved = bytes.fromhex(cb["vin"][0]["txinwitness"][0])
    assert len(reserved) == 32
    commits = [bytes.fromhex(o["scriptPubKey"]["hex"]) for o in cb["vout"] if o["scriptPubKey"]["hex"].startswith("6a24aa21a9ed")]
    assert commits[-1][6:38] == sha256d(wl[-1][0] + reserved), "the witness commitment does not match"
    out = {"height": height, "block": h, "n_tx": len(txs), "merkle_root": blk["merkleroot"], "coinbase": raw.hex(), "reserved": reserved.hex(),
           "coinbase_branch": [x.hex() for x in merkle_branch(tl, 0)], "witness_root": wl[-1][0].hex(), "txs": []}
    for i in picks:
        assert txs[i]["txid"] != txs[i]["hash"], "not a segwit transaction"
        out["txs"].append({"index": i, "txid": txs[i]["txid"], "wtxid_display": txs[i]["hash"], "wtxid": wtxids[i].hex(),
                           "wtxid_branch": [x.hex() for x in merkle_branch(wl, i)]})
    assert len(out["txs"][0]["wtxid_branch"]) == len(out["coinbase_branch"])
    return out


def checkpoint(c, height):
    start = height // 2016 * 2016
    return {"height": height, "hash": c.raw(height)[1], "bits": c.bits(height),
            "times": [c.time(x) for x in range(height - 10, height + 1)], "period_start_time": c.time(start)}


def positive(c, name, retarget_height, before, after):
    cp_h = retarget_height - before
    last = retarget_height + after
    run = [c.raw(x)[0].hex() for x in range(cp_h + 1, last + 1)]
    return {"name": name, "checkpoint": checkpoint(c, cp_h), "headers": run, "retarget_height": retarget_height,
            "bits_before": c.bits(retarget_height - 1), "bits_at_retarget": c.bits(retarget_height),
            "result": "extended", "tip_height": last, "tip_hash": c.raw(last)[1], "hv": last}


def mutate(raw_hex, **kw):
    """A header with one field replaced: prev (bytes), time, bits, nonce."""
    raw = bytearray.fromhex(raw_hex)
    if "prev" in kw:
        raw[4:36] = kw["prev"]
    if "time" in kw:
        raw[68:72] = struct.pack("<I", kw["time"])
    if "bits" in kw:
        raw[72:76] = struct.pack("<I", kw["bits"])
    if "nonce" in kw:
        raw[76:80] = struct.pack("<I", kw["nonce"])
    return bytes(raw).hex()


def main():
    c = Chain()
    A = positive(c, "A", 979776, 76, 124)
    B = positive(c, "B", 689472, 30, 30)
    C = positive(c, "C", 683424, 30, 30)
    assert A["checkpoint"]["height"] == 979700 and A["tip_height"] == 979900 and 979776 == 486 * 2016
    assert A["bits_before"] != A["bits_at_retarget"] and B["bits_before"] != B["bits_at_retarget"] and C["bits_before"] != C["bits_at_retarget"]
    run, base_h = A["headers"], A["checkpoint"]["height"]
    at = lambda height: height - base_h - 1                      # index of a height in A's run
    neg = []

    def case(name, headers, reason=None, result=None, preload=0):
        neg.append({"name": name, "base": "A", "preload": preload, "headers": headers, "reason": reason, "result": result})
    # a run that does not link: header 10's prev field names some other block
    h = list(run[:30])
    h[10] = mutate(h[10], prev=bytes([7]) * 32)
    case("broken prev link", h, "does not connect")
    # a header whose nonce is changed fails its proof of work
    h = list(run[:60])
    h[50] = mutate(h[50], nonce=struct.unpack("<I", bytes.fromhex(h[50])[76:80])[0] ^ 1)
    case("nonce changed", h, "proof of work")
    # at the retarget the previous period's bits are carried over
    h = list(run[:at(979776) + 5])
    h[at(979776)] = mutate(h[at(979776)], bits=A["bits_before"])
    case("previous period's nBits carried over the retarget", h, "expected %08x" % A["bits_at_retarget"])
    # a changed nBits in the middle of a period
    h = list(run[:60])
    h[40] = mutate(h[40], bits=A["bits_before"] - 1)
    case("wrong nBits mid-period", h, "expected %08x" % A["bits_before"])
    # a timestamp equal to the median time past of the eleven before it
    times = A["checkpoint"]["times"] + [c.time(x) for x in range(base_h + 1, base_h + 21)]
    h = list(run[:30])
    n = 20
    window = sorted(times[n:n + 11])                               # the eleven headers before run header n are times[n .. n + 10]
    h[n] = mutate(h[n], time=window[5])
    case("timestamp equal to the median time past", h, "median time past")
    h = list(run[:30])
    h[n] = mutate(h[n], time=window[5] - 1)
    case("timestamp below the median time past", h, "median time past")
    # a run that does not connect to the device's tip or to its last 144 headers
    case("run that does not connect", list(run[10:20]), "neither the tip nor among")
    # a valid run on a header 20 behind the tip has less work than the tip: not adopted, nothing changes
    case("competing run with less work", list(run[40:46]), result="not_heavier", preload=60)
    # the first header of the run is not 80 bytes
    case("a header of 79 bytes", [run[0][:-2]], "not 80")
    case("no headers", [], "no headers")

    # a proof needs the work of 36 blocks at the checkpoint's target (the lowest the device has accepted); the headers after the
    # retarget at 979,776 are easier, so 36 of them fall short and the shortest real run is longer
    need = CHAIN_WORK_BLOCKS * work_of(decode_compact(A["checkpoint"]["bits"])[0])
    work = lambda height: work_of(decode_compact(c.bits(height))[0])
    n_end = next(n for n in range(MIN_CHAIN_HEADERS, 200) if sum(work(979900 - k) for k in range(n)) >= need)
    n_sw = next(n for n in range(MIN_CHAIN_HEADERS, 200) if sum(work(979800 + k) for k in range(n)) >= need)
    assert sum(work(979900 - k) for k in range(n_end - 1)) < need and sum(work(979800 + k) for k in range(n_sw - 1)) < need
    CH = chain_proof(c, 979757)
    CS = chain_proof(c, 979900 - n_end + 1, n_end)
    SW = chain_proof(c, 979800, n_sw)
    SL = chain_proof(c, 979800)
    assert CH["first"] + 143 == A["tip_height"] == 979900 and CH["last_hash"] == A["tip_hash"] and CS["last_hash"] == A["tip_hash"]
    assert SL["first"] + 143 == 979943
    I = inclusion(c, 979800, [1, 196, 391])
    assert SW["coinbase"] == I["coinbase"] and SW["coinbase_branch"] == I["coinbase_branch"] == SL["coinbase_branch"]
    assert A["checkpoint"]["height"] < I["height"] < A["tip_height"] and I["n_tx"] == 392

    out = {"about": "Real mainnet headers read from a Bitcoin Core node (getblockhash, getblockheader raw hex). Hashes in display order. "
                    "Headers are 80-byte hex strings. A negative case alters one field of A's headers; preload says how many of A's "
                    "headers the device accepts first.",
           "positive": [A, B, C], "negative": neg, "inclusion": I, "chain": CH, "chain_short": CS, "sweep_chain": SW, "sweep_chain_long": SL}
    with open(os.path.join(VEC, "device_vectors.json"), "w") as f:
        json.dump(out, f, indent=1)
    for p in (A, B, C):
        print("run %s: checkpoint %d %s, headers %d..%d, retarget %d bits %08x -> %08x, tip %s" % (
            p["name"], p["checkpoint"]["height"], p["checkpoint"]["hash"], p["checkpoint"]["height"] + 1, p["tip_height"],
            p["retarget_height"], p["bits_before"], p["bits_at_retarget"], p["tip_hash"]))
    print("%d negative cases" % len(neg))
    print("work needed: 36 x %d = %d; the shortest real run ending at 979,900 has %d headers, the shortest from 979,800 has %d" % (
        work_of(decode_compact(A["checkpoint"]["bits"])[0]), need, n_end, n_sw))
    for name, x in (("chain", CH), ("chain_short", CS), ("sweep_chain", SW), ("sweep_chain_long", SL)):
        print("%s: headers %d..%d, first block %s, coinbase %d bytes, branch %d, proof %d bytes" % (
            name, x["first"], x["first"] + len(x["headers"]) - 1, x["block"], len(x["coinbase"]) // 2, len(x["coinbase_branch"]),
            2 + 80 * len(x["headers"]) + (1 if len(x["coinbase"]) // 2 < 253 else 3) + len(x["coinbase"]) // 2 + 1 + 32 * len(x["coinbase_branch"])))
    print("inclusion: block %d %s, %d transactions, coinbase txid %s, proved indices %s" % (
        I["height"], I["block"], I["n_tx"], sha256d(bytes.fromhex(I["coinbase"]))[::-1].hex(), [t["index"] for t in I["txs"]]))


if __name__ == "__main__":
    main()
