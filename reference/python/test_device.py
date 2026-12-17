"""Tests for qop_device: header validation on real mainnet headers (device_vectors.json, made by device_vectors.py) and on headers
mined here at trivial difficulty, the owner's and the clock's check of the tip, the dated form's day gate, restore, and W on the
epoch account: its abandon rule and the proofs that confirm the device's own founding sweep, on a real mainnet block (979,800) and on
blocks built here. Nothing here builds a dated tree or signs a W key: the gates are tested, not the signatures. The one signature made
is E's, in the founding sweeps, to show that fresh randomness gives two devices different bytes."""
import copy
import hashlib
import json
import os
import random
import struct
import sys

import qop_device as dev
from device_vectors import merkle_branch, merkle_levels
from qop_device import (CHAIN_WORK_BLOCKS, MIN_CHAIN_HEADERS, Device, HeaderChain, HeaderError, ProofDevice, Refused, Params, MAINNET, REGTEST, WITNESS_MAGIC,
                        bip34_height, coinbase_script_sig, compact_size, decode_chain_proof, decode_compact, encode_chain_proof, encode_compact,
                        next_work_required, sha256d, work_of)

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "..", "vectors")
V = json.load(open(os.path.join(VEC, "device_vectors.json")))
fails = []
total = 0


def check(name, cond, detail=""):
    global total
    total += 1
    if not cond:
        fails.append(name)
        print("FAIL " + name + (" -> %s" % (detail,) if detail != "" else ""))


def raises(fn, exc, text=None):
    try:
        fn()
    except exc as e:
        return text is None or text in str(e)
    return False


def snap(d):
    return (d.state(), copy.deepcopy(d.store))


def checkpoint_of(cp):
    return {"height": cp["height"], "hash": bytes.fromhex(cp["hash"])[::-1], "bits": cp["bits"], "times": cp["times"],
            "period_start_time": cp["period_start_time"]}


# ---- header construction for the synthetic chains

def mine(prev_hash, time, bits, tag=b"", params=REGTEST, merkle=None):
    """An 80-byte header on prev_hash that meets bits' target (found by trying nonces). merkle: the header's merkle root, by default
    a hash of the other fields."""
    target = decode_compact(bits)[0]
    if merkle is None:
        merkle = hashlib.sha256(tag + prev_hash + struct.pack("<I", time)).digest()
    nonce = 0
    while True:
        raw = struct.pack("<i32s32sIII", 0x20000000, prev_hash, merkle, time, bits, nonce)
        if int.from_bytes(sha256d(raw), "little") <= target:
            return raw
        nonce += 1


def chain_of(prev_hash, time, bits, n, step=600, tag=b""):
    out = []
    for _ in range(n):
        time += step
        raw = mine(prev_hash, time, bits, tag)
        out.append(raw)
        prev_hash = sha256d(raw)
    return out


def hash_of(raw):
    return sha256d(raw)


def time_of(raw):
    return struct.unpack("<I", raw[68:72])[0]


def reg_checkpoint(height=100, t=1_700_000_000, bits=0x207fffff):
    return {"height": height, "hash": hashlib.sha256(b"cp%d" % height).digest(), "bits": bits,
            "times": [t - 6000 + 600 * i for i in range(11)], "period_start_time": 0}


def reg_device(height=100, t=1_700_000_000, b0=0, store=None, owns=None):
    return Device(REGTEST, reg_checkpoint(height, t), b0, store, owns)


def advance(d, n, step=600, tag=b""):
    """Mine n regtest headers on the device's tip and give them to it."""
    run = chain_of(d.tip.hash, d.tip_time, 0x207fffff, n, step, tag)
    return d.accept(run)


def test_compact():
    # Bitcoin Core's arith_uint256 tests for SetCompact and GetCompact
    for bits, target, neg, ovf in ((0x00123456, 0, False, False), (0x01003456, 0, False, False), (0x02000056, 0, False, False),
                                   (0x03000000, 0, False, False), (0x04000000, 0, False, False), (0x00923456, 0, False, False),
                                   (0x01123456, 0x12, False, False), (0x01fedcba, 0x7e, True, False),
                                   (0x02123456, 0x1234, False, False), (0x03123456, 0x123456, False, False),
                                   (0x04123456, 0x12345600, False, False), (0x04923456, 0x12345600, True, False),
                                   (0x05009234, 0x92340000, False, False), (0x20123456, 0x12345600 << 8 * 28, False, False),
                                   (0xff123456, None, False, True), (0x1d00ffff, 0xffff << 8 * 26, False, False)):
        t, n, o = decode_compact(bits)
        check("SetCompact %08x" % bits, (n, o) == (neg, ovf) and (target is None or t == target), (hex(t), n, o))
    for target, bits in ((0, 0), (0x12, 0x01120000), (0x80, 0x02008000), (0x1234, 0x02123400), (0x123456, 0x03123456),
                         (0x12345600, 0x04123456), (0x92340000, 0x05009234), (0xffff << 8 * 26, 0x1d00ffff),
                         (2 ** 255 - 1, 0x207fffff)):
        check("GetCompact %x" % target, encode_compact(target) == bits, hex(encode_compact(target)))
    # round trips of real nBits
    for p in V["positive"]:
        for b in (p["bits_before"], p["bits_at_retarget"]):
            check("compact round trip %08x" % b, encode_compact(decode_compact(b)[0]) == b)
    check("mainnet powLimit has compact 1d00ffff", encode_compact(MAINNET.pow_limit) == 0x1d00ffff)
    check("regtest powLimit has compact 207fffff", encode_compact(REGTEST.pow_limit) == 0x207fffff)


def test_real_runs():
    for p in V["positive"]:
        cp = checkpoint_of(p["checkpoint"])
        run = [bytes.fromhex(h) for h in p["headers"]]
        # the retarget, computed from the real timestamps with Core's rule, gives the real nBits
        r = p["retarget_height"]
        cph = p["checkpoint"]["height"]
        times = {cph - 10 + i: t for i, t in enumerate(p["checkpoint"]["times"])}
        times.update({cph + 1 + i: time_of(h) for i, h in enumerate(run)})
        calc = next_work_required(p["bits_before"], times[r - 1], p["checkpoint"]["period_start_time"], MAINNET.pow_limit)
        check("run %s: CalculateNextWorkRequired gives the real nBits at %d" % (p["name"], r), calc == p["bits_at_retarget"],
              "%08x" % calc)
        # whole run in one call
        d = Device(MAINNET, cp, 0)
        res = d.accept(run)
        check("run %s: extended" % p["name"], res == p["result"], res)
        check("run %s: tip height" % p["name"], d.tip_height == p["tip_height"], d.tip_height)
        check("run %s: tip hash" % p["name"], d.tip.hash[::-1].hex() == p["tip_hash"])
        check("run %s: hv" % p["name"], d.hv == p["hv"] == p["tip_height"])
        check("run %s: work above zero" % p["name"], d.tip.cum > 0)
        # the same run in pieces of 7, one header at a time at the end
        d2 = Device(MAINNET, cp, 0)
        for i in range(0, len(run), 7):
            d2.accept(run[i:i + 7])
        check("run %s: pieces give the same state" % p["name"], d2.state() == d.state())
        d3 = Device(MAINNET, cp, 0)
        for h in run:
            d3.accept([h])
        check("run %s: one by one gives the same state" % p["name"], d3.state() == d.state())
        # the retarget's period start is kept (and the previous one too)
        check("run %s: period starts kept" % p["name"], r in d.periods and r - 2016 in d.periods, sorted(d.periods))
        # the same run again changes nothing
        before = snap(d)
        res = d.accept(run[-5:])
        check("run %s: resubmitting the last headers is not heavier" % p["name"], res == "not_heavier" and snap(d) == before, res)
    A = V["positive"][0]
    check("run A crosses 979,776 and ends at 979,900", A["retarget_height"] == 979776 and A["tip_height"] == 979900
          and A["checkpoint"]["height"] == 979700 and A["bits_before"] != A["bits_at_retarget"])


def test_negative():
    A = V["positive"][0]
    cp = checkpoint_of(A["checkpoint"])
    run = [bytes.fromhex(h) for h in A["headers"]]
    for n in V["negative"]:
        d = Device(MAINNET, cp, 0)
        if n["preload"]:
            d.accept(run[:n["preload"]])
        before = snap(d)
        headers = [bytes.fromhex(h) for h in n["headers"]]
        if n["result"] is not None:
            res = d.accept(headers)
            check("negative: " + n["name"], res == n["result"], res)
        else:
            check("negative: " + n["name"], raises(lambda: d.accept(headers), HeaderError, n["reason"]), n["reason"])
        check("negative: %s leaves the state unchanged" % n["name"], snap(d) == before)
    # the less-work case must have left hv where the real run put it
    d = Device(MAINNET, cp, 0)
    d.accept(run[:60])
    d.accept(run[40:46])
    check("less-work run: hv stays 979,760", d.hv == 979760 and d.tip_height == 979760)
    # the less-work case, in the file: a valid run is accepted afterwards
    check("a valid run still extends afterwards", d.accept(run[60:80]) == "extended" and d.hv == 979780)
    # a run whose later header is bad is refused whole, though its early headers are good
    d = Device(MAINNET, cp, 0)
    bad = list(run[:30])
    bad[29] = bad[29][:76] + bytes([bad[29][76] ^ 1]) + bad[29][77:]
    before = snap(d)
    check("a bad last header refuses the whole run", raises(lambda: d.accept(bad), HeaderError, "proof of work") and snap(d) == before)
    check("hv did not move for the good headers before it", d.hv == 979700)
    # nBits that are not a target: above powLimit, negative, overflowing, zero
    for name, bits, text in (("nBits above powLimit", 0x1e00ffff, "not a valid target"), ("negative nBits", 0x1d80ffff, "not a valid target"),
                             ("overflowing nBits", 0xff123456, "not a valid target"), ("zero target", 0x1d000000, "not a valid target")):
        raw = struct.pack("<i32s32sIII", 0x20000000, cp["hash"], b"\0" * 32, cp["times"][-1] + 600, bits, 0)
        check("bits: " + name, raises(lambda: d.accept([raw]), HeaderError, text) and snap(d) == before)
    # the retarget's bits are exact, not near: one off is refused
    d = Device(MAINNET, cp, 0)
    d.accept(run[:at(run, 979775)])
    r = list(run[at(run, 979775):at(run, 979776) + 1])
    r[-1] = r[-1][:72] + struct.pack("<I", A["bits_at_retarget"] + 1) + r[-1][76:]
    check("retarget bits one off", raises(lambda: d.accept(r), HeaderError, "expected %08x" % A["bits_at_retarget"]))
    # the genuine retarget header goes through where the one-off was refused
    d = Device(MAINNET, cp, 0)
    d.accept(run[:at(run, 979775)])
    check("the real retarget header is accepted", d.accept(run[at(run, 979775):at(run, 979776) + 1]) == "extended" and d.hv == 979776)


def at(run, height):
    return height - 979700 - 1


def test_regtest_reorgs():
    d = reg_device()
    main = chain_of(d.tip.hash, d.tip_time, 0x207fffff, 10)
    check("regtest: ten headers extend", d.accept(main) == "extended" and d.tip_height == 110 and d.hv == 110)
    # a heavier run on the header 2 behind the tip replaces its last two
    parent = hash_of(main[7])
    fork = chain_of(parent, time_of(main[7]), 0x207fffff, 3, tag=b"f")
    before = snap(d)
    # a run of equal work (two headers) is valid and not adopted
    check("regtest: equal work not adopted", d.accept(fork[:2]) == "not_heavier" and snap(d) == before)
    check("regtest: reorg of the last 2 by a run of 3", d.accept(fork) == "reorg")
    check("regtest: tip is the fork's last", d.tip.hash == hash_of(fork[2]) and d.tip_height == 111 and d.hv == 111)
    # the old branch is no longer the best chain: a run on it has less work, and extending it by one is not enough
    old_ext = chain_of(hash_of(main[9]), time_of(main[9]), 0x207fffff, 1, tag=b"o")
    check("regtest: parent no longer on the best chain", raises(lambda: d.accept(old_ext), HeaderError, "neither the tip"))
    # a run in which a later header is bad changes nothing, even if the first would be a heavier reorg
    parent = hash_of(fork[0])
    f2 = chain_of(parent, time_of(fork[0]), 0x207fffff, 3, tag=b"g")
    f2[2] = f2[2][:68] + struct.pack("<I", time_of(f2[2])) + struct.pack("<I", 0x20000000) + f2[2][76:]
    before = snap(d)
    check("regtest: a bad header in a reorg refuses it whole", raises(lambda: d.accept(f2), HeaderError) and snap(d) == before)
    # reorg back up to 143 headers: parent 143 deep is allowed, 144 deep is not
    d = reg_device()
    long_run = chain_of(d.tip.hash, d.tip_time, 0x207fffff, 150)
    d.accept(long_run)
    tip_h = d.tip_height
    ok_parent = long_run[150 - 144]       # 143 headers below... window holds the last 144 headers, this is its first
    f = chain_of(hash_of(ok_parent), time_of(ok_parent), 0x207fffff, 144, tag=b"deep")
    check("regtest: a reorg from the oldest kept header is allowed", d.accept(f) == "reorg" and d.tip_height == tip_h + 1)
    d = reg_device()
    d.accept(long_run)
    too_deep = long_run[150 - 145]
    f = chain_of(hash_of(too_deep), time_of(too_deep), 0x207fffff, 160, tag=b"deeper")
    before = snap(d)
    check("regtest: a reorg from beyond the 144th header is refused", raises(lambda: d.accept(f), HeaderError, "neither the tip")
          and snap(d) == before)
    # regtest has no retargeting: bits must equal the previous header's
    d = reg_device()
    raw = mine(d.tip.hash, d.tip_time + 600, 0x201fffff)
    check("regtest: no retarget, changed bits refused", raises(lambda: d.accept([raw]), HeaderError, "expected 207fffff"))
    # median time past: a header at the median is refused, one above it is fine
    d = reg_device()
    med = sorted(d.tip_time - 6000 + 600 * i for i in range(11))[5]
    check("regtest: timestamp at the median refused", raises(lambda: d.accept([mine(d.tip.hash, med, 0x207fffff)]), HeaderError, "median"))
    check("regtest: timestamp one above the median accepted", d.accept([mine(d.tip.hash, med + 1, 0x207fffff)]) == "extended")
    # the median moves as the chain grows: the next header must beat the new median of the last eleven
    d = reg_device()
    d.accept(chain_of(d.tip.hash, d.tip_time, 0x207fffff, 6))
    times = sorted(r.time for r in d.recs[-11:])
    check("regtest: median of the last eleven after six headers", times[5] == d.recs[-6].time)
    check("regtest: below the new median refused", raises(lambda: d.accept([mine(d.tip.hash, times[5], 0x207fffff)]), HeaderError, "median"))
    # timestamps may go backwards between headers as long as they beat the median
    d = reg_device()
    h1 = mine(d.tip.hash, d.tip_time + 5000, 0x207fffff)
    h2 = mine(hash_of(h1), d.tip_time + 100, 0x207fffff)
    check("regtest: a timestamp below the previous header's, above the median, is valid", d.accept([h1, h2]) == "extended")
    # a header past the checkpoint's own data: an empty run, a wrong-length header
    check("regtest: empty run refused", raises(lambda: d.accept([]), HeaderError, "no headers"))


def test_retarget_reorg():
    """A reorg across a retarget boundary, on a chain with mainnet's retarget rule and an easy powLimit. The main chain's period is slow
    (no change: capped at the powLimit), the heavier fork's is 4x fast (target / 4, so each header is worth 4x), and the fork is
    shorter. hv stays at the main chain's height."""
    synth = Params("synth", 2 ** 255 - 1, True)
    R = 3 * 2016
    T0 = 1_600_000_000
    cp_height = R - 20
    cp_time = T0 + 91_600
    cp = {"height": cp_height, "hash": hashlib.sha256(b"synth").digest(), "bits": 0x207fffff,
          "times": [cp_time - 6000 + 600 * i for i in range(11)], "period_start_time": T0}
    d = Device(synth, cp, 0)
    shared = chain_of(cp["hash"], cp_time, 0x207fffff, 14)           # heights R-19 .. R-6, time of the last = T0 + 100,000
    d.accept(shared)
    P = d.tip
    check("synth: parent at R-6, time T0 + 100,000", P.height == R - 6 and P.time == T0 + 100_000, (P.height, P.time))
    # main: a huge gap first, so the period took longer than two weeks
    main, h, tm = [], P.hash, P.time
    for i in range(15):
        tm = T0 + 1_300_000 if i == 0 else tm + 600
        raw = mine(h, tm, 0x207fffff, b"main")
        main.append(raw)
        h = hash_of(raw)
    check("synth: main run crosses the boundary at the same bits", d.accept(main) == "extended" and d.tip_height == R + 9
          and d.tip.bits == 0x207fffff and d.hv == R + 9, (d.tip_height, hex(d.tip.bits)))
    check("synth: both period starts kept", sorted(d.periods) == [R - 2016, R], sorted(d.periods))
    # fork: fast, 1000 s apart; the period's span is 105,000 s, clamped to a quarter of two weeks
    fork, h, tm = [], P.hash, P.time
    for i in range(5):
        tm += 1000
        raw = mine(h, tm, 0x207fffff, b"fork")
        fork.append(raw)
        h = hash_of(raw)
    new_bits = encode_compact(decode_compact(0x207fffff)[0] * (14 * 24 * 3600 // 4) // (14 * 24 * 3600))
    check("synth: expected fork bits are a quarter of the target", new_bits == 0x201fffff, hex(new_bits))
    after = []
    for i in range(3):
        tm += 1000
        raw = mine(h, tm, new_bits, b"fork")
        after.append(raw)
        h = hash_of(raw)
    before = snap(d)
    # at the boundary with the wrong (old) bits: refused
    bad = mine(hash_of(fork[-1]), time_of(fork[-1]) + 1000, 0x207fffff, b"fork")
    check("synth: fork carrying old bits over the boundary refused", raises(lambda: d.accept(fork + [bad]), HeaderError, "expected 201fffff"))
    # up to the boundary: 5 headers of work 1 against 15 of the main chain: not heavier
    check("synth: the fork alone is not heavier", d.accept(fork + after[:1]) == "not_heavier" and snap(d) == before)
    # with three headers past the boundary: 5 + 3 * 4 = 17 > 15
    check("synth: fork across the boundary with more work wins", d.accept(fork + after) == "reorg")
    check("synth: tip is the fork's, below hv", d.tip_height == R + 2 and d.tip.bits == new_bits and d.hv == R + 9,
          (d.tip_height, d.hv))
    check("synth: hv did not fall", d.hv == R + 9)
    check("synth: the fork's period start replaced the main chain's", d.periods[R] == time_of(after[0]) - 0 and
          d.periods[R] != before[0][1][-1][1], d.periods)
    # a continued extension after the reorg uses the fork's bits
    check("synth: extension at the new bits", d.accept([mine(d.tip.hash, d.tip_time + 600, new_bits, b"x")]) == "extended")
    check("synth: extension at the old bits refused", raises(lambda: d.accept([mine(d.tip.hash, d.tip_time + 600, 0x207fffff, b"y")]),
                                                              HeaderError, "expected 201fffff"))
    # a retarget header that needs a period start the device does not keep is refused with its reason
    cp2 = dict(cp, height=R + 5, period_start_time=T0)
    d2 = Device(synth, cp2, 0)
    d2.accept(chain_of(cp2["hash"], cp2["times"][-1], 0x207fffff, 3))
    check("synth: checkpoint just past a boundary keeps its period start", d2.periods == {R: T0})
    # a reorg that reaches back over the boundary needs the previous period's start: the checkpoint's header is the only fork parent
    # the device knows by hash, so a run on an unknown block is refused
    check("synth: a run on an unknown block is refused", raises(lambda: d2.accept([mine(sha256d(b"unknown"), 1, 0x207fffff)]), HeaderError,
                                                              "neither the tip"))


def test_time_checks():
    S = 1_800_000_000
    assert S % 3600 == 0
    for tip, want, name in ((S - 7200, None, "tip exactly 2 h before the hour: passes"),
                            (S - 7201, "tip too old", "one second older: too old"),
                            (S - 1, None, "tip just before the hour"), (S, None, "tip at the hour start"),
                            (S + 3600 + 7199, None, "tip one second below 3 h past the hour start: passes"),
                            (S + 3600 + 7200, "earlier than the chain", "tip 3 h past the hour start: refused")):
        d = reg_device(t=tip)
        r = d.owner_time_check(S)
        check("owner_time_check: " + name, (r is None and want is None) or (r is not None and want is not None and want in r), r)
        check("owner_time_check: time_ok follows the result (%s)" % name, d.time_ok == (r is None))
    check("owner_time_check: a stated time that is not an hour start is refused", reg_device(t=S).owner_time_check(S + 1) is not None)
    now = 1_800_000_123
    for tip, want, name in ((now - 7200, None, "tip exactly 2 h behind: passes"), (now - 7201, "too old", "one second more: refused"),
                            (now + 7200, None, "tip exactly 2 h ahead: passes"), (now + 7201, "earlier", "one second more: refused"),
                            (now, None, "tip at the clock")):
        d = reg_device(t=tip)
        r = d.clock_time_check(now)
        check("clock_time_check: " + name, (r is None and want is None) or (r is not None and want is not None and want in r), r)
    # the real tip of run A: the owner states the hour of its timestamp, then each neighbouring hour
    A = V["positive"][0]
    d = Device(MAINNET, checkpoint_of(A["checkpoint"]), 0)
    d.accept([bytes.fromhex(h) for h in A["headers"]])
    t = d.tip_time
    hour = t // 3600 * 3600
    check("owner check on the real tip: its own hour", d.owner_time_check(hour) is None)
    check("owner check on the real tip: 2 h later is fine", d.owner_time_check(hour + 7200) is None or (t < hour + 7200 - 7200))
    check("owner check on the real tip: 4 h later is too late", "too old" in (d.owner_time_check(hour + 4 * 3600) or ""))
    check("owner check on the real tip: 3 h earlier is earlier than the chain", "earlier" in (d.owner_time_check(hour - 3 * 3600) or ""))
    check("clock check on the real tip: now = tip time", d.clock_time_check(t) is None)


def test_day_gate():
    b0 = 1000
    t = 5                                   # day 5 starts at height 1720; its key signs from 1726 to 1863
    T = b0 + 144 * t
    d = reg_device(height=T + 3, b0=b0)
    check("gate: horizon", d.horizon(t) == T and d.horizon(t + 1) == T + 144)
    check("gate: hv below T + 6 refuses the day", "has not begun" in (d.may_sign_day("a", t) or ""))
    advance(d, 2)
    check("gate: hv = T + 5 refuses", d.hv == T + 5 and d.may_sign_day("a", t) is not None)
    advance(d, 1)
    check("gate: hv = T + 6 allows", d.hv == T + 6 and d.may_sign_day("a", t) is None)
    # the hole this closes: the host names a future day
    snap0 = snap(d)
    for future in (t + 1, t + 2, t + 100):
        check("gate: future day %d refused" % future, raises(lambda: d.sign_day("a", future, b"\x01" * 32), Refused, "has not begun"))
    check("gate: a refused future day records nothing", snap(d) == snap0 and d.store["days"] == {})
    # the old rule would have signed it: it trusted the host's t, with only t > last to check
    last = -1
    check("gate: the old rule (t > last, host's word) allows the future day", t + 100 > last)
    # a day before the current one: its window has passed
    check("gate: an earlier day (its window is over) is refused", "is over" in (d.may_sign_day("a", t - 1) or ""))
    # record, then repeat
    sigs = []
    seen_in_store = []

    def signer(day):
        seen_in_store.append(copy.deepcopy(d.store["days"]))      # the record is there before the signature exists
        sigs.append(day)
        return b"sig%d" % day
    msg = hashlib.sha256(b"tx").digest()
    check("gate: valid day signs and records", d.sign_day("a", t, msg, signer) == b"sig5" and d.store["days"] == {"a": {"5": msg.hex()}})
    check("gate: recorded before the signature", seen_in_store == [{"a": {"5": msg.hex()}}])
    check("gate: the same message again returns the same bytes", d.sign_day("a", t, msg, signer) == b"sig5" and d.store["days"]["a"] == {"5": msg.hex()})
    check("gate: a different message at the recorded day is refused", raises(lambda: d.sign_day("a", t, b"\x02" * 32, signer), Refused, "different"))
    check("gate: t <= last refused for a new day below", d.may_sign_day("a", t - 1) is not None)
    check("gate: another address is independent", d.may_sign_day("b", t) is None)
    # the next day waits for its own start
    check("gate: day t + 1 not yet", d.may_sign_day("a", t + 1) is not None)
    advance(d, 144 - 6)                              # hv = T + 144 = T(t + 1)
    check("gate: at hv = T(t + 1) day t is over", "is over" in (d.may_sign_day("b", t) or ""))
    check("gate: the repeat of a recorded day is still answered", d.sign_day("a", t, msg, signer) == b"sig5")
    check("gate: day t + 1 not before + 6", d.hv == T + 144 and d.may_sign_day("a", t + 1) is not None)
    advance(d, 6)
    check("gate: day t + 1 at hv = T(t + 1) + 6", d.may_sign_day("a", t + 1) is None)
    # t <= last: a lower day cannot go after a higher one even if its window were open (rolled-forward store)
    d.store["days"]["c"] = {"9": "00"}
    check("gate: t <= last recorded refused", "not above the last day recorded" in (d.may_sign_day("c", t + 1) or ""))
    # the signer raising still leaves the record: it counts as used
    d2 = reg_device(height=T + 6, b0=b0)

    def boom(day):
        raise RuntimeError("crash")
    check("gate: a crash after the record keeps the record", raises(lambda: d2.sign_day("a", t, msg, boom), RuntimeError)
          and d2.store["days"] == {"a": {"5": msg.hex()}})
    # after a restore: t >= t0 + 2
    d3 = reg_device(height=T + 20, b0=b0)
    d3.clock_time_check(d3.tip_time)
    r = d3.restore(v=3)
    check("gate restore: t0 = (H - B0) // 144", r["ok"] and r["t0"] == t and r["H"] == T + 20, r)
    check("gate restore: hv inside day t, which is below t0 + 2", d3.may_sign_day("a", t) is not None)
    advance(d3, 144 - 20 + 6)                        # hv = T(t + 1) + 6
    check("gate restore: day t0 + 1 refused (the true day when the tip was a day stale)", "before t0 + 2" in (d3.may_sign_day("a", t + 1) or ""))
    advance(d3, 144)                                 # hv = T(t + 2) + 6
    check("gate restore: day t0 + 2 allowed", d3.may_sign_day("a", t + 2) is None)
    # a device that has a record keeps it across a re-created Device on the same store
    d4 = Device(REGTEST, reg_checkpoint(T + 6), b0, d2.store)
    check("gate: the store carries the record to a new Device", d4.may_sign_day("a", t) is not None and d4.hv == T + 6)


def test_restore():
    b0 = 1000
    H0 = b0 + 144 * 7 + 30
    rng = random.Random(5)
    d = reg_device(height=H0, b0=b0)
    check("restore: refused without a time check", "no owner or clock check" in d.restore(v=2)["reason"])
    S = (d.tip_time + 3600) // 3600 * 3600
    check("restore: owner check passes", d.owner_time_check(S) is None)
    r = d.restore(v=2)
    check("restore: H = hv, t0 from it, v kept", r == {"ok": True, "H": H0, "v": 2, "t0": 7}, r)
    check("restore: the record is in the store", d.store["restore"]["H"] == H0 and d.store["restore"]["v"] == 2)
    check("restore: the check is used up", "no owner or clock check" in d.restore(v=2)["reason"])
    # a second restore while one is live is refused
    d.clock_time_check(d.tip_time)
    check("restore: refused while an account is live", "abandon it first" in d.restore(v=2)["reason"])
    # v not in range; v drawn by the device
    d = reg_device(height=H0, b0=b0)
    d.clock_time_check(d.tip_time)
    check("restore: v of 16 refused", not d.restore(v=16)["ok"] and not d.restore(v=-1)["ok"])
    r = d.restore(rng=rng)
    check("restore: v drawn from rng, in 0..15, stored", r["ok"] and 0 <= r["v"] < 16 and d.store["restore"]["v"] == r["v"], r)
    drawn = set()
    for k in range(60):
        dd = reg_device(height=H0, b0=b0)
        dd.clock_time_check(dd.tip_time)
        drawn.add(dd.restore(rng=rng)["v"])
    check("restore: the draw covers the range", drawn == set(range(16)), sorted(drawn))
    # H before B0 is refused
    d = reg_device(height=500, b0=b0)
    d.clock_time_check(d.tip_time)
    check("restore: hv below B0 refused", not d.restore(v=0)["ok"])
    # activity above hv: refused until synced, with wait
    d = reg_device(height=H0, b0=b0)
    d.clock_time_check(d.tip_time)
    r = d.restore(v=1, activity_height=H0 + 1)
    check("restore: activity above hv refused until synced", not r["ok"] and r["wait"] and "sync" in r["reason"], r)
    check("restore: activity at hv is fine", d.restore(v=1, activity_height=H0)["ok"])
    # the epoch account of (H, v) already shows activity: wait for a later block, keep v, take the new hv
    d = reg_device(height=H0, b0=b0)
    d.clock_time_check(d.tip_time)
    active = lambda H, v: (H, v) == (H0, 4)
    r = d.restore(v=4, epoch_active=active)
    check("restore: used epoch account waits", not r["ok"] and r["wait"], r)
    d.clock_time_check(d.tip_time)
    check("restore: no later block yet, still waiting", not d.restore(epoch_active=active)["ok"])
    advance(d, 1)
    check("restore: a new block clears the time check", not d.time_ok)
    d.clock_time_check(d.tip_time)
    r = d.restore(epoch_active=active)
    check("restore: later block taken as H, v kept", r["ok"] and r["H"] == H0 + 1 and r["v"] == 4, r)
    # the next restore after an abandonment needs a later block than the abandoned one
    d.abandon()
    check("restore: abandon marks the account", d.store["restore"]["abandoned"] and d.may_sign_epoch_w() is not None)
    d.clock_time_check(d.tip_time)
    r = d.restore()
    check("restore: no later block than the abandoned one", not r["ok"] and r["wait"], r)
    advance(d, 2)
    d.clock_time_check(d.tip_time)
    r = d.restore()
    check("restore: after abandonment a later block gives a new account, same v", r["ok"] and r["H"] == H0 + 3 and r["v"] == 4, r)
    check("restore: t0 follows H", r["t0"] == (H0 + 3 - b0) // 144)


# ---- the epoch account and the founding sweep

def founding_sweeps():
    """Two E-signed spends of the same coin to index 0 of one epoch account, with different aux randomness, and a third with the
    first's aux. Returns (wtxids, txids, locktime, coin, valid)."""
    import wallet_vectors as w
    import qop_sign as qs
    import qop_ref as r
    seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    B0 = w.EPOCH_B0
    ev = w.epoch_vector(seed, w.EPOCH_H1, 0, B0)
    path = [int(x[:-1]) for x in ev["path"].split("/")[1:]]
    sk = w.derive(seed, path + [0])
    s = w.derive(seed, path + [1]).to_bytes(32, "big")
    cE = bytes([0xe3]) + w.gate_of(s)[0] + w.leaf(0xe4, bytes.fromhex(ev["W_content"]))[:16]
    spent = [(50000, b"\x53\x20" + bytes.fromhex(ev["q"]))]
    out = []
    for aux in (b"\x01" * 32, b"\x02" * 32, b"\x01" * 32):
        tx = r.Tx(2, [r.TxIn(hashlib.sha256(b"old coin").digest(), 0, b"", 0xFFFFFFFD)],
                  [r.TxOut(49000, b"\x53\x20" + bytes.fromhex(ev["q"]))], [[]], w.EPOCH_H1)
        m = r.message_for(tx, spent, 0, 0, None)
        tx.witnesses[0] = [qs.sign_e(sk, cE, m, aux=aux), cE]
        valid = r.validate_tx(r.parse_tx(r.serialize_tx(tx)), spent)["valid"]
        out.append((sha256d(r.serialize_tx(tx, witness=True)), sha256d(r.serialize_tx(tx, witness=False)), valid,
                    r.serialize_tx(tx).hex()))
    return out, w.EPOCH_H1, w.EPOCH_B0


SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
_spk_cache = {}


def derive_spk(path):
    """The scriptPubKey the wallet's seed gives at a host-claimed path [QP, coin, account, (block,) change, index], by the real
    derivation of wallet_vectors (trees of height 2); None for a path that is not of that form."""
    import wallet_vectors as w
    key = tuple(path)
    if key not in _spk_cache:
        p = list(path)
        spk = None
        if p[:1] == [w.QP] and len(p) in (5, 6):
            v = w.vector(SEED, p[-1], h=2, change=p[-2], account=p[2], coin=p[1], block=p[3] if len(p) == 6 else None)
            spk = b"\x53\x20" + bytes.fromhex(v["q"])
        _spk_cache[key] = spk
    return _spk_cache[key]


def owns(spk, path):
    """What a device holding SEED answers: does the seed derive spk at this path."""
    return derive_spk(path) == spk


def wallet_input(outpoint, path):
    """An input the host shows with the true scriptPubKey of the path it names."""
    return (outpoint, derive_spk(path), path)


def epoch_device(B0, H, extra=0, v=3, owns=owns):
    """A device restored at block H (B0 as given), with `extra` more headers validated on top."""
    d = reg_device(height=H, b0=B0, owns=owns)
    d.clock_time_check(d.tip_time)
    r = d.restore(v=v)
    assert r["ok"] and r["H"] == H
    if extra:
        advance(d, extra)
    return d


# ---- blocks built here: a coinbase with a witness commitment and some transactions, with the merkle trees the proofs need

def coinbase_bytes(outputs, script=b"\x03\x01\x02\x03"):
    """A coinbase transaction serialized without witness data, paying 0 to each of the scriptPubKeys (each under 253 bytes)."""
    out = struct.pack("<i", 2) + b"\x01" + bytes(32) + b"\xff" * 4 + bytes([len(script)]) + script + b"\xff" * 4 + bytes([len(outputs)])
    for spk in outputs:
        out += struct.pack("<q", 0) + bytes([len(spk)]) + spk
    return out + struct.pack("<I", 0)


class Block:
    """wtxids are the block's transactions after the coinbase. before / after: extra outputs on either side of the commitment; commit:
    a commitment other than BIP 141's; raw_coinbase: any bytes in place of the coinbase. root is the header's merkle root."""

    def __init__(self, wtxids, reserved=bytes(32), before=(), after=(), commit=None, raw_coinbase=None):
        self.wtxids, self.reserved = list(wtxids), reserved
        self.wl = merkle_levels([bytes(32)] + self.wtxids)
        self.witness_root = self.wl[-1][0]
        c = sha256d(self.witness_root + reserved) if commit is None else commit
        self.coinbase = coinbase_bytes([b"\x00\x14" + bytes(20)] + list(before) + [WITNESS_MAGIC + c] + list(after)) \
            if raw_coinbase is None else raw_coinbase
        self.tl = merkle_levels([sha256d(self.coinbase)] + [sha256d(b"txid" + w) for w in self.wtxids])
        self.root = self.tl[-1][0]
        self.hash = self.height = None

    def proof(self, w):
        i = 1 + self.wtxids.index(w)
        return {"block": self.hash, "coinbase": self.coinbase, "reserved": self.reserved, "coinbase_branch": merkle_branch(self.tl, 0),
                "wtxid": w, "wtxid_branch": merkle_branch(self.wl, i), "wtxid_index": i}


def put_block(devs, wtxids, **kw):
    """Mine one header on the tip of every device in devs (they share it) whose merkle root commits to a Block of these wtxids."""
    blk = Block(wtxids, **kw)
    tip = devs[0].tip
    raw = mine(tip.hash, tip.time + 600, 0x207fffff, b"blk", merkle=blk.root)
    for d in devs:
        assert d.tip.hash == tip.hash and d.accept([raw]) == "extended"
    blk.hash, blk.height = sha256d(raw), devs[0].tip_height
    return blk


def fork_from(d, height, n, tag, merkle=None):
    """n regtest headers on the header at `height` of d's chain, the first with the given merkle root. A second later than the chain's
    own header there, so that a header with the same merkle root is another header."""
    p = next(r for r in d.recs if r.height == height)
    first = mine(p.hash, p.time + 601, 0x207fffff, tag, merkle=merkle)
    return [first] + chain_of(sha256d(first), time_of(first), 0x207fffff, n - 1, tag=tag)


def refused(fn, text):
    return raises(fn, Refused, text)


def test_epoch():
    sweeps, H, B0 = founding_sweeps()
    (w1, t1, ok1, _), (w2, t2, ok2, _), (w3, t3, ok3, _) = sweeps
    check("epoch: E sweeps with different aux are valid", ok1 and ok2 and ok3)
    check("epoch: same txid, different wtxid for different aux", t1 == t2 and w1 != w2)
    check("epoch: same aux gives the same bytes (the stated residual)", w1 == w3 and t1 == t3)
    coin, other_coin = "aa" * 32 + ":0", "bb" * 32 + ":1"
    own_in = wallet_input(coin, [9000, 0, 0, 0, 0])
    other_in = wallet_input(other_coin, [9000, 0, 0, 0, 5])

    # --- the margin: hv >= H + 145, and the sweep six deep
    d = epoch_device(B0, H, 0)
    check("epoch: founding sweep needs the right locktime", raises(lambda: d.sign_founding_sweep(w1, H + 1, [coin]), Refused, "nLockTime"))
    check("epoch: no record from the refused sweep", d.store["restore"]["sweeps"] == [] and d.store["restore"]["coins"] == [])
    seen = []
    d.sign_founding_sweep(w1, H, [coin], lambda: seen.append(copy.deepcopy(d.store["restore"]["sweeps"])))
    check("epoch: the sweep's wtxid and coins are recorded before the signer runs", seen == [[w1.hex()]] and d.store["restore"]["coins"] == [coin])
    check("epoch: nothing signs before anything is confirmed", d.may_sign_epoch_w() is not None)
    advance(d, 2)
    blk = put_block([d], [w1])                           # the sweep is in the block at H + 3
    check("epoch: the proof is accepted", d.confirm_sweep(blk.proof(w1)) is None)
    check("epoch: the confirmation's height is the header's", d.store["restore"]["confirmed"] == {w1.hex(): {"height": H + 3, "block": blk.hash.hex()}})
    advance(d, 2)                                        # hv = H + 5; confirmed at H + 3 with the tip at H + 5: three confirmations
    check("epoch: confirmed but not deep nor late enough", d.may_sign_epoch_w() is not None)
    advance(d, 144 - 5 - 1)                              # hv = H + 143 ... then H + 144
    advance(d, 1)
    check("epoch: hv = H + 144 refused (six deep is met, the margin is not)", d.hv == H + 144 and "below H + 145" in d.may_sign_epoch_w())
    advance(d, 1)
    check("epoch: hv = H + 145 with the sweep six deep allows W", d.hv == H + 145 and d.may_sign_epoch_w() is None)

    # --- six deep: five confirmations are not enough
    d = epoch_device(B0, H, 0)
    d.sign_founding_sweep(w1, H, [coin])
    advance(d, 140)
    blk = put_block([d], [w1])                           # in the block at H + 141
    advance(d, 4)                                        # hv = H + 145, the margin met; the block and four on top: five confirmations
    d.confirm_sweep(blk.proof(w1))
    check("epoch: five confirmations refused", d.hv == H + 145 and "deep" in (d.may_sign_epoch_w() or ""))
    advance(d, 1)
    check("epoch: six confirmations allowed", d.may_sign_epoch_w() is None)
    # a reorganisation that replaces the block drops the confirmation; the old proof names a block the device no longer holds
    blk2 = Block([w1])
    fork = fork_from(d, H + 140, 7, b"f", merkle=blk2.root)         # 7 headers against the 6 it replaces
    blk2.hash, blk2.height = sha256d(fork[0]), H + 141
    check("epoch: the heavier fork replaces the block", d.accept(fork) == "reorg" and d.tip_height == H + 147)
    check("epoch: a sweep reorganised out no longer counts", d.store["restore"]["confirmed"] == {} and "deep" in (d.may_sign_epoch_w() or ""))
    check("epoch: the old proof is refused", refused(lambda: d.confirm_sweep(blk.proof(w1)), "not a header this device keeps"))
    d.confirm_sweep(blk2.proof(w1))
    check("epoch: and counts again once it is back, in the new block's height", d.may_sign_epoch_w() is None
          and d.store["restore"]["confirmed"][w1.hex()]["height"] == H + 141)

    # --- another device builds the same sweep in the same block: different wtxid, same txid; it confirms, ours does not
    a, b = epoch_device(B0, H, 0), epoch_device(B0, H, 0)
    a.sign_founding_sweep(w1, H, [coin])
    b.sign_founding_sweep(w2, H, [coin])
    check("epoch: two devices record different wtxids", a.store["restore"]["sweeps"] != b.store["restore"]["sweeps"])
    blk = put_block([a, b], [w1])                        # w1 is the one that confirmed
    advance(a, 150)
    advance(b, 150)
    a.confirm_sweep(blk.proof(w1))
    check("epoch: the other device cannot take w1's confirmation for its own", refused(lambda: b.confirm_sweep(blk.proof(w1)), "not one this device signed")
          and b.store["restore"]["confirmed"] == {})
    for dd in (a, b):
        dd.see_tx(w1, inputs=[own_in], pays_index0=True)
    check("epoch: the device whose bytes confirmed may sign W", a.may_sign_epoch_w() is None)
    check("epoch: the other device sees a different wtxid spend its coin and abandons", b.store["restore"]["abandoned"]
          and "abandoned" in (b.may_sign_epoch_w() or ""))
    advance(b, 10)
    check("epoch: the abandoned one signs nothing there even after more blocks", b.may_sign_epoch_w() is not None)
    # the same txid with a different witness is a different wtxid: it must be treated as another transaction
    a2 = epoch_device(B0, H, 0)
    a2.sign_founding_sweep(w1, H, [coin])
    check("epoch: same txid, different witness abandons", a2.see_tx(w2, inputs=[own_in]) and a2.store["restore"]["abandoned"] and t1 == t2)
    # the byte-identical sweep (same aux) is not told apart: the residual
    c1, c2 = epoch_device(B0, H, 0), epoch_device(B0, H, 0)
    c1.sign_founding_sweep(w1, H, [coin])
    c2.sign_founding_sweep(w3, H, [coin])
    blk = put_block([c1, c2], [w1])
    advance(c1, 150)
    advance(c2, 150)
    for dd in (c1, c2):
        dd.confirm_sweep(blk.proof(w1))
        dd.see_tx(w1, inputs=[own_in], pays_index0=True)
    check("epoch: byte-identical sweeps both pass (the residual)", c1.may_sign_epoch_w() is None and c2.may_sign_epoch_w() is None)

    # --- rule (3): a transaction that pays index 0 and spends other coins of the wallet
    e = epoch_device(B0, H, 0)
    e.sign_founding_sweep(w1, H, [coin])
    blk = put_block([e], [w1])
    advance(e, 150)
    e.confirm_sweep(blk.proof(w1))
    e.see_tx(w1, inputs=[own_in], pays_index0=True)
    check("epoch: own sweep confirmed deep, may sign", e.may_sign_epoch_w() is None)
    check("epoch: a foreign sweep of other coins of the wallet paying index 0 abandons",
          e.see_tx(w2, inputs=[other_in], pays_index0=True) and "abandoned" in (e.may_sign_epoch_w() or ""))
    f = epoch_device(B0, H, 0)
    f.sign_founding_sweep(w1, H, [coin])
    check("epoch: a foreign transaction in the mempool paying index 0 abandons too", f.see_tx(w2, inputs=[other_in], pays_index0=True))
    f2 = epoch_device(B0, H, 0)
    f2.sign_founding_sweep(w1, H, [coin])
    check("epoch: a transaction unrelated to the account changes nothing", not f2.see_tx(w2, inputs=[other_in]) and not f2.store["restore"]["abandoned"])
    check("epoch: nor does a spend of coins the sweep did not take", f2.may_sign_epoch_w() is not None and not f2.store["restore"]["abandoned"])
    # a replacement the device itself signed counts as its own
    g = epoch_device(B0, H, 0)
    g.sign_founding_sweep(w1, H, [coin])
    g.sign_founding_sweep(w2, H, [coin, other_coin])                       # a fee bump, with another coin, same locktime
    check("epoch: replacement is recorded", g.store["restore"]["sweeps"] == [w1.hex(), w2.hex()])
    blk = put_block([g], [w2])
    advance(g, 150)
    check("epoch: a replacement seen by the device is not foreign", not g.see_tx(w2, inputs=[own_in, other_in], pays_index0=True))
    g.confirm_sweep(blk.proof(w2))
    check("epoch: the replacement confirming six deep allows W", g.may_sign_epoch_w() is None)
    # after abandonment the device signs no sweep for the old account
    check("epoch: no founding sweep after abandonment", raises(lambda: b.sign_founding_sweep(w1, H, [coin]), Refused, "no live"))
    check("epoch: no proof after abandonment", refused(lambda: b.confirm_sweep(blk.proof(w2)), "no live"))
    # restore again after abandonment: a later block, new account
    b.clock_time_check(b.tip_time)
    r = b.restore()
    check("epoch: abandoned device restores at a later block", r["ok"] and r["H"] > H and r["v"] == 3, r)
    check("epoch: the new account starts with nothing signed", b.may_sign_epoch_w() is not None and b.store["restore"]["sweeps"] == [])
    # W refuses with no restore at all
    check("epoch: no restore, no epoch W", "no restore" in (reg_device().may_sign_epoch_w() or ""))
    check("epoch: no restore, no proof", refused(lambda: reg_device().confirm_sweep(blk.proof(w2)), "no live"))
    # the restore's dated gate carries on: t0 + 2
    check("epoch: t0 of the new account is above the old one's", b.store["restore"]["t0"] >= (H - B0) // 144)


def test_abandon_rule():
    """A transaction makes the device abandon only if it spends a coin of the wallet and (pays index 0 or spends a coin the device's
    sweeps spent). The wallet's coins are told by the derivation: owns(spk, path) here derives from the seed with wallet_vectors."""
    import wallet_vectors as wv
    sweeps, H, B0 = founding_sweeps()
    w1, w2 = sweeps[0][0], sweeps[1][0]
    QP = wv.QP
    coin = "aa" * 32 + ":0"
    own_in = wallet_input(coin, [QP, 0, 0, 0, 0])                       # the coin the sweep spent
    wal_a = wallet_input("bb" * 32 + ":1", [QP, 0, 0, 0, 5])            # other coins of the wallet
    wal_b = wallet_input("cc" * 32 + ":2", [QP, 0, 0, 1, 2])
    stranger = ("dd" * 32 + ":0", b"\x00\x14" + bytes(20), [QP, 0, 0, 0, 5])         # someone else's coin, a path of the wallet claimed
    stranger2 = ("ee" * 32 + ":0", b"\x51\x20" + b"\x07" * 32, [1, 2, 3])            # and one with a path that is not of the wallet's form
    wrong_path = ("ff" * 32 + ":3", derive_spk([QP, 0, 0, 0, 5]), [QP, 0, 0, 0, 6])   # the wallet's script at index 5, claimed at 6
    check("abandon: the derivation gives the wallet's scripts and nothing else", derive_spk([QP, 0, 0, 0, 5]) != derive_spk([QP, 0, 0, 0, 6])
          and derive_spk([1, 2, 3]) is None and owns(wal_a[1], wal_a[2]) and not owns(wal_a[1], wal_b[2]) and not owns(stranger[1], stranger[2]))

    def fresh(**kw):
        d = epoch_device(B0, H, 0, **kw)
        d.sign_founding_sweep(w1, H, [coin])
        return d

    # --- stranger's dust to index 0, before and after the sweep confirms: nothing changes, W still signs when it may
    d = fresh()
    before = snap(d)
    for name, ins in (("a stranger's coin", [stranger]), ("a coin of no known path", [stranger2]), ("a path that does not derive to the script", [wrong_path]),
                      ("several", [stranger, stranger2, wrong_path]), ("no inputs listed", [])):
        check("abandon: dust to index 0 from %s (unconfirmed) changes nothing" % name, not d.see_tx(w2, inputs=ins, pays_index0=True) and snap(d) == before)
    blk = put_block([d], [w1])
    advance(d, 150)
    d.confirm_sweep(blk.proof(w1))
    check("abandon: the sweep is six deep, W may sign", d.may_sign_epoch_w() is None)
    dust = put_block([d], [w2])                                                       # the dust, now in a block
    before = snap(d)
    for name, ins in (("a stranger's coin", [stranger]), ("a path that does not derive to the script", [wrong_path])):
        check("abandon: dust to index 0 from %s (confirmed) changes nothing" % name, not d.see_tx(w2, inputs=ins, pays_index0=True) and snap(d) == before)
    advance(d, 3)
    check("abandon: W still signs after the dust", d.may_sign_epoch_w() is None and not d.store["restore"]["abandoned"])

    # --- a twin sweep that spends another coin of the wallet and pays index 0
    d = fresh()
    check("abandon: a transaction of the wallet's coin paying index 0 abandons", d.see_tx(w2, inputs=[wal_a], pays_index0=True) and d.store["restore"]["abandoned"])
    check("abandon: and W is refused", "abandoned" in (d.may_sign_epoch_w() or "") and not d.see_tx(w2, inputs=[wal_a], pays_index0=True))
    d = fresh()
    check("abandon: one wallet coin among strangers' is enough", d.see_tx(w2, inputs=[stranger, wal_b, stranger2], pays_index0=True))
    d = fresh()
    check("abandon: a wallet coin at a change address counts", d.see_tx(w2, inputs=[wal_b], pays_index0=True))
    # --- it spends a coin of the wallet but pays nothing to index 0, and not a coin of ours: nothing
    d = fresh()
    before = snap(d)
    check("abandon: a spend of the wallet's other coins that pays elsewhere changes nothing", not d.see_tx(w2, inputs=[wal_a, wal_b]) and snap(d) == before)
    # --- a spend of a coin our sweep spent
    d = fresh()
    check("abandon: a transaction spending a coin our sweep spent abandons (it need not pay index 0)", d.see_tx(w2, inputs=[own_in]) and d.store["restore"]["abandoned"])
    d = fresh()
    check("abandon: so does one that pays index 0 as well", d.see_tx(w2, inputs=[own_in], pays_index0=True))
    d = fresh()
    check("abandon: the coin our sweep spent counts whatever path the host names", d.see_tx(w2, inputs=[(coin, stranger[1], stranger[2])]) and d.store["restore"]["abandoned"])
    # --- the device's own sweep is not a stranger
    d = fresh()
    check("abandon: our own sweep shown again changes nothing", not d.see_tx(w1, inputs=[own_in], pays_index0=True) and not d.store["restore"]["abandoned"])
    # --- a device that cannot derive owns no coin: only its own sweeps' coins make it abandon
    d = fresh(owns=None)
    check("abandon: without a derivation a payment to index 0 changes nothing", not d.see_tx(w2, inputs=[wal_a], pays_index0=True))
    check("abandon: without a derivation a coin of our sweep still abandons", d.see_tx(w2, inputs=[own_in]))
    # --- no account, nothing to abandon
    check("abandon: no restore, no abandon", not reg_device(owns=owns).see_tx(w2, inputs=[wal_a], pays_index0=True))


# ---- confirmation by inclusion proof, on a real block of run A

def mainnet_proof(t, **over):
    I = V["inclusion"]
    p = {"block": bytes.fromhex(I["block"])[::-1], "coinbase": bytes.fromhex(I["coinbase"]), "reserved": bytes.fromhex(I["reserved"]),
         "coinbase_branch": [bytes.fromhex(x) for x in I["coinbase_branch"]], "wtxid": bytes.fromhex(t["wtxid"]),
         "wtxid_branch": [bytes.fromhex(x) for x in t["wtxid_branch"]], "wtxid_index": t["index"]}
    p.update(over)
    return p


def flip(b, i=0):
    return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]


def test_inclusion_mainnet():
    I = V["inclusion"]
    A = V["positive"][0]
    cp = checkpoint_of(A["checkpoint"])
    run = [bytes.fromhex(h) for h in A["headers"]]
    T = I["txs"]
    H = 979600                                                   # a restore from before the checkpoint, in a store the device kept

    def device(tip, signed=None):
        """A device on run A up to height tip, restored at H, whose own sweeps are the real transactions in `signed` (indices into T)."""
        store = {"restore": {"v": 3, "H": H, "t0": 0, "tried_H": None, "abandoned": False, "sweeps": [], "coins": [], "confirmed": {}}}
        d = Device(MAINNET, cp, 0, store, owns=owns)
        if tip > 979700:
            d.accept(run[:tip - 979700])
        for i in (range(len(T)) if signed is None else signed):
            d.sign_founding_sweep(bytes.fromhex(T[i]["wtxid"]), H, [])
        return d

    check("inclusion: the block is in run A, with 392 transactions and a coinbase", A["checkpoint"]["height"] < I["height"] < A["tip_height"]
          and I["n_tx"] == 392 and len(I["coinbase_branch"]) == 9 and [t["index"] for t in T] == [1, 196, 391])
    check("inclusion: the wtxids differ from the txids (segwit)", all(t["txid"] != t["wtxid_display"] for t in T)
          and all(bytes.fromhex(t["wtxid_display"])[::-1].hex() == t["wtxid"] for t in T))
    d = device(979900)
    rec = next(r for r in d.recs if r.height == I["height"])
    check("inclusion: the device holds the block's header, merkle root and all", rec.hash[::-1].hex() == I["block"] and rec.merkle[::-1].hex() == I["merkle_root"])
    check("inclusion: no proof, no confirmation", "deep" in (d.may_sign_epoch_w() or ""))
    for t in T:
        check("inclusion: the proof of transaction %d is accepted" % t["index"], d.confirm_sweep(mainnet_proof(t)) is None)
    check("inclusion: the height is the header's, and the block is recorded",
          all(c == {"height": 979800, "block": rec.hash.hex()} for c in d.store["restore"]["confirmed"].values()) and len(d.store["restore"]["confirmed"]) == 3)
    check("inclusion: 101 confirmations, W allowed", d.tip_height - 979800 + 1 == 101 and d.may_sign_epoch_w() is None)
    check("inclusion: the same proof again is the same record", d.confirm_sweep(mainnet_proof(T[0])) is None and len(d.store["restore"]["confirmed"]) == 3)

    # --- the boundary: the block and four on top is five deep, five on top is six
    d = device(979804, [1])
    d.confirm_sweep(mainnet_proof(T[1]))
    check("inclusion: tip 979,804 is five deep and refused", d.tip_height == 979804 and d.hv >= H + 145 and "deep" in (d.may_sign_epoch_w() or ""))
    d.accept(run[104:105])
    check("inclusion: tip 979,805 is six deep and allowed", d.tip_height == 979805 and d.may_sign_epoch_w() is None)

    # --- each piece wrong: refused, nothing recorded
    cb = bytes.fromhex(I["coinbase"])
    at_commit = cb.index(WITNESS_MAGIC)
    t = T[1]
    cases = [
        ("a wrong wtxid branch", mainnet_proof(t, wtxid_branch=[flip(x) if k == 4 else x for k, x in enumerate(mainnet_proof(t)["wtxid_branch"])]), "witness commitment"),
        ("a wtxid branch with two siblings swapped", mainnet_proof(t, wtxid_branch=[mainnet_proof(t)["wtxid_branch"][k] for k in (1, 0, 2, 3, 4, 5, 6, 7, 8)]), "witness commitment"),
        ("another transaction's branch", mainnet_proof(t, wtxid_branch=mainnet_proof(T[0])["wtxid_branch"]), "witness commitment"),
        ("a wrong index", mainnet_proof(t, wtxid_index=197), "witness commitment"),
        ("an index with extra high bits", mainnet_proof(t, wtxid_index=196 + 512), "too big"),
        ("a wrong coinbase branch", mainnet_proof(t, coinbase_branch=[flip(x) if k == 2 else x for k, x in enumerate(mainnet_proof(t)["coinbase_branch"])]), "merkle root"),
        ("a coinbase branch of another tree", mainnet_proof(t, coinbase_branch=mainnet_proof(t)["wtxid_branch"]), "merkle root"),
        ("a wrong reserved value", mainnet_proof(t, reserved=b"\x01" + bytes(31)), "witness commitment"),
        ("a reserved value of 31 bytes", mainnet_proof(t, reserved=bytes(31)), "witness commitment"),
        ("a commitment output altered", mainnet_proof(t, coinbase=flip(cb, at_commit + 6)), "merkle root"),
        ("a coinbase with another output altered", mainnet_proof(t, coinbase=flip(cb, 60)), "merkle root"),
        ("a longer coinbase branch", mainnet_proof(t, coinbase_branch=mainnet_proof(t)["coinbase_branch"] + [bytes(32)]), "differ in length"),
        ("a shorter wtxid branch", mainnet_proof(t, wtxid_branch=mainnet_proof(t)["wtxid_branch"][:-1]), "differ in length"),
        ("a block hash that is not in the chain", mainnet_proof(t, block=bytes(range(32))), "not a header this device keeps"),
        ("the block hash of its neighbour", mainnet_proof(t, block=rec.hash[:-1] + bytes([rec.hash[-1] ^ 1])), "not a header this device keeps"),
        ("a wtxid the device did not sign", mainnet_proof(t, wtxid=bytes(range(32))), "not one this device signed"),
    ]
    d = device(979900, [1])
    before = snap(d)
    for name, proof, text in cases:
        check("inclusion: refused, %s" % name, refused(lambda: d.confirm_sweep(proof), text) and snap(d) == before, name)
    check("inclusion: still not confirmed after all of them", "deep" in (d.may_sign_epoch_w() or ""))
    check("inclusion: the genuine proof is accepted after them", d.confirm_sweep(mainnet_proof(t)) is None and d.may_sign_epoch_w() is None)
    # a sweep the device signed, proved with another transaction's branch at its own index, is not that transaction
    d = device(979900, [0])
    check("inclusion: a signed wtxid proved by the branch of another is refused", refused(lambda: d.confirm_sweep(mainnet_proof(T[0], wtxid_branch=mainnet_proof(T[2])["wtxid_branch"])), "witness commitment"))
    # the checkpoint is a header the device holds but with no merkle root: a block it cannot prove anything in
    d = device(979700, [1])
    check("inclusion: the checkpoint's own hash is refused", refused(lambda: d.confirm_sweep(mainnet_proof(t, block=bytes.fromhex(A["checkpoint"]["hash"])[::-1])),
                                                                     "not a header this device keeps"))
    # the same block on a device that has not reached it
    d = device(979750, [1])
    check("inclusion: a block above the device's tip is refused", refused(lambda: d.confirm_sweep(mainnet_proof(t)), "not a header this device keeps"))
    # a device with a sweep signed but another transaction proved
    d = device(979900, [0])
    check("inclusion: a transaction the device signed nothing for is refused", refused(lambda: d.confirm_sweep(mainnet_proof(T[2])), "not one this device signed"))


# ---- confirmation by inclusion proof, on blocks built here

def test_inclusion_old_block():
    """A block that has left the kept headers is proved by the headers from it up to one the device keeps."""
    I = V["inclusion"]
    A = V["positive"][0]
    run = [bytes.fromhex(h) for h in A["headers"]]
    T = I["txs"]
    t = T[1]
    H = 979600
    at = lambda height: height - 979701                           # index of a header in run A
    base = at(979850)
    cp = {"height": 979850, "hash": sha256d(run[base]), "bits": struct.unpack("<I", run[base][72:76])[0],
          "times": [time_of(run[base - 10 + i]) for i in range(11)], "period_start_time": time_of(run[at(979776)])}

    def late(signed=(1,)):
        """A device whose checkpoint is 979,850 (above the block), synced to 979,900."""
        store = {"restore": {"v": 3, "H": H, "t0": 0, "tried_H": None, "abandoned": False, "sweeps": [], "coins": [], "confirmed": {}}}
        d = Device(MAINNET, cp, 0, store, owns=owns)
        d.accept(run[at(979851):])
        for i in signed:
            d.sign_founding_sweep(bytes.fromhex(T[i]["wtxid"]), H, [])
        return d
    d = late()
    check("old block: the device's kept headers start above the block", d.tip_height == 979900 and d.recs[0].height > 979800
          and not any(r.hash == sha256d(run[at(979800)]) for r in d.recs))
    check("old block: without the headers it cannot be proved", refused(lambda: d.confirm_sweep(mainnet_proof(t)), "not a header this device keeps")
          and "deep" in (d.may_sign_epoch_w() or ""))
    chain = run[at(979800):at(979850) + 1]                        # 979,800 .. 979,850, the last the checkpoint
    check("old block: the list runs from the block to the checkpoint", len(chain) == 51 and sha256d(chain[0])[::-1].hex() == I["block"])
    before = snap(d)
    cases = [
        ("a header whose prev is wrong", chain[:10] + [chain[10][:4] + bytes(32) + chain[10][36:]] + chain[11:], "does not link"),
        ("a nonce changed in a header", chain[:10] + [chain[10][:76] + bytes(4)] + chain[11:], "does not link"),
        ("a header dropped in the middle", chain[:10] + chain[11:], "does not link"),
        ("a header repeated", chain[:10] + [chain[10]] + chain[10:], "does not link"),
        ("a list that ends at a header not kept", chain[:40], "do not end at a header"),
        ("a list that ends at nothing the device has", chain[:-1] + [mine(sha256d(chain[-2]), 1, 0x207fffff)], "do not end at a header"),
        ("headers of an earlier stretch, named as the block", run[at(979701):at(979710)], "do not end at a header"),
        ("an empty list", [], "no headers"),
        ("a header of 79 bytes", [chain[0][:-1]] + chain[1:], "headers:"),
        ("the first header is not the block named", chain[1:], "not the block named"),
    ]
    for name, hs, text in cases:
        proof = mainnet_proof(t, headers=hs, **({"block": sha256d(hs[0])} if "named as the block" in name else {}))
        check("old block: refused, %s" % name, refused(lambda: d.confirm_sweep(proof), text) and snap(d) == before, name)
    # another block's header as B: the chain links and ends at a kept header, but its merkle root is not the coinbase's
    other = chain[1:]
    proof = mainnet_proof(t, headers=other, block=sha256d(other[0]))
    check("old block: refused, another block's header as B", refused(lambda: d.confirm_sweep(proof), "merkle root") and snap(d) == before)
    # a list that ends at a kept header above the checkpoint, not at the checkpoint itself
    long = run[at(979800):at(979860) + 1]
    proof = mainnet_proof(t, headers=long)
    check("old block: a list ending above the checkpoint is accepted", d.confirm_sweep(proof) is None
          and d.store["restore"]["confirmed"] == {bytes.fromhex(t["wtxid"]).hex(): {"height": 979800, "block": sha256d(chain[0]).hex()}})
    d = late()
    check("old block: accepted from the checkpoint's list, at the block's height", d.confirm_sweep(mainnet_proof(t, headers=chain)) is None
          and d.store["restore"]["confirmed"][bytes.fromhex(t["wtxid"]).hex()] == {"height": 979800, "block": sha256d(chain[0]).hex()})
    check("old block: 101 confirmations, W allowed", d.tip_height - 979800 + 1 == 101 and d.may_sign_epoch_w() is None)
    # the five-deep boundary through the same path: the list needs only to reach a kept header
    d = late()
    d.confirm_sweep(mainnet_proof(t, headers=chain))
    d.store["restore"]["confirmed"][bytes.fromhex(t["wtxid"]).hex()]["height"] = d.tip_height - 4
    check("old block: the depth counted is the recorded height's", "deep" in (d.may_sign_epoch_w() or ""))
    # a device that still keeps the block takes either form
    d3 = Device(MAINNET, checkpoint_of(A["checkpoint"]), 0, {"restore": {"v": 3, "H": H, "t0": 0, "tried_H": None, "abandoned": False,
                                                                           "sweeps": [bytes.fromhex(t["wtxid"]).hex()], "coins": [], "confirmed": {}}})
    d3.accept(run)
    check("old block: the headers form also works for a block the device keeps",
          d3.confirm_sweep(mainnet_proof(t, headers=run[at(979800):at(979805) + 1])) is None
          and d3.store["restore"]["confirmed"][bytes.fromhex(t["wtxid"]).hex()]["height"] == 979800)
    # a confirmation below the kept headers stays through a reorg, whichever way it was proved: regtest, the real proof
    sweeps, H2, B0 = founding_sweeps()
    real_w, real_root = bytes.fromhex(t["wtxid"]), bytes.fromhex(I["merkle_root"])[::-1]
    d4 = epoch_device(B0, H2, 144)
    d4.sign_founding_sweep(real_w, H2, [])
    raw = mine(d4.tip.hash, d4.tip_time + 600, 0x207fffff, b"real", merkle=real_root)
    tail = chain_of(sha256d(raw), time_of(raw), 0x207fffff, 200)
    d4.accept([raw] + tail)
    check("old block: regtest, the block is below the kept headers", d4.recs[0].height > H2 + 145 and d4.tip_height == H2 + 345)
    check("old block: regtest, no headers, no proof", refused(lambda: d4.confirm_sweep(mainnet_proof(t, block=sha256d(raw))), "not a header this device keeps"))
    check("old block: regtest, 201 headers to the tip prove it", d4.confirm_sweep(mainnet_proof(t, block=sha256d(raw), headers=[raw] + tail)) is None
          and d4.store["restore"]["confirmed"][real_w.hex()] == {"height": H2 + 145, "block": sha256d(raw).hex()})
    check("old block: regtest, a shallow reorg keeps it", d4.accept(fork_from(d4, d4.tip_height - 2, 3, b"old")) == "reorg"
          and d4.may_sign_epoch_w() is None)


def test_inclusion_synthetic():
    sweeps, H, B0 = founding_sweeps()
    w1 = sweeps[0][0]

    def attempt(setup=None, **kw):
        """A fresh device that signed w1; a block built with kw holding it; what confirm_sweep says (None for accepted)."""
        d = epoch_device(B0, H, 0)
        d.sign_founding_sweep(w1, H, [])
        blk = put_block([d], [w1], **kw)
        proof = blk.proof(w1)
        if setup:
            proof = setup(proof)
        try:
            return d.confirm_sweep(proof)
        except Refused as e:
            return str(e)
    check("synthetic: a plain block is accepted", attempt() is None)
    # trees of every size from the coinbase alone with one transaction to nine, every index, odd levels repeat their last node
    ok = True
    for n in range(1, 10):
        d = epoch_device(B0, H, 0)
        ws = [sha256d(b"w%d.%d" % (n, i)) for i in range(n)]
        for w in ws:
            d.sign_founding_sweep(w, H, [])
        blk = put_block([d], ws)
        for w in ws:
            ok = ok and d.confirm_sweep(blk.proof(w)) is None
    check("synthetic: every transaction of blocks of 1 to 9 transactions proves", ok)
    # the witness commitment, BIP 141: the last output with the 6a24aa21a9ed prefix of at least 38 bytes
    good = WITNESS_MAGIC + bytes(32)                          # a commitment output that is wrong (the true one is the other)
    check("synthetic: a changed commitment is refused", "witness commitment" in (attempt(commit=bytes(32)) or ""))
    c = bytearray(sha256d(Block([w1]).witness_root + bytes(32)))
    c[31] ^= 1
    check("synthetic: a commitment one bit off is refused", "witness commitment" in (attempt(commit=bytes(c)) or ""))
    check("synthetic: the commitment of another reserved value is refused", "witness commitment" in (attempt(reserved=b"\x05" * 32, setup=lambda p: dict(p, reserved=bytes(32))) or ""))
    check("synthetic: the right reserved value, not zero, is accepted", attempt(reserved=b"\x05" * 32) is None)
    check("synthetic: a reserved value of 33 bytes is refused", attempt(reserved=b"\x05" * 33) is not None)
    check("synthetic: a wrong output after the true commitment wins (the last one is the commitment)", "witness commitment" in (attempt(after=[good]) or ""))
    check("synthetic: a wrong output before the true commitment does not matter", attempt(before=[good]) is None)
    check("synthetic: a short output with the prefix after the commitment is not a commitment", attempt(after=[WITNESS_MAGIC + b"\x01" * 10]) is None)
    check("synthetic: an output of exactly 37 bytes with the prefix is not one either", attempt(after=[WITNESS_MAGIC + b"\x01" * 31]) is None)
    check("synthetic: an output of 38 bytes with the prefix is one", "witness commitment" in (attempt(after=[WITNESS_MAGIC + b"\x01" * 32]) or ""))
    check("synthetic: a longer commitment output counts by its first 32 bytes", attempt(
        raw_coinbase=coinbase_bytes([b"\x00\x14" + bytes(20), WITNESS_MAGIC + sha256d(Block([w1]).witness_root + bytes(32)) + b"extra"])) is None)
    check("synthetic: a coinbase with no commitment is refused", "no witness commitment" in (attempt(raw_coinbase=coinbase_bytes([b"\x00\x14" + bytes(20)])) or ""))
    check("synthetic: the prefix must start the output", "no witness commitment" in (attempt(
        raw_coinbase=coinbase_bytes([b"\x00" + WITNESS_MAGIC + bytes(32)])) or ""))
    # a coinbase that is not one transaction without witness data
    good_cb = Block([w1]).coinbase
    for name, raw in (("truncated", good_cb[:-1]), ("with a byte more", good_cb + b"\x00"), ("empty", b""), ("a witness serialization", good_cb[:4] + b"\x00\x01" + good_cb[4:])):
        check("synthetic: a coinbase that is %s is refused" % name, "the coinbase:" in (attempt(raw_coinbase=raw) or ""), name)
    # branches of different lengths with every hash relation holding: a coinbase two levels down, the wtxid one level down
    d = epoch_device(B0, H, 0)
    d.sign_founding_sweep(w1, H, [])
    wroot = sha256d(bytes(32) + w1)
    cbytes = coinbase_bytes([b"\x00\x14" + bytes(20), WITNESS_MAGIC + sha256d(wroot + bytes(32))])
    a_sib, b_sib = sha256d(b"a"), sha256d(b"b")
    root = sha256d(sha256d(sha256d(cbytes) + a_sib) + b_sib)
    tip = d.tip
    raw = mine(tip.hash, tip.time + 600, 0x207fffff, b"x", merkle=root)
    d.accept([raw])
    proof = {"block": sha256d(raw), "coinbase": cbytes, "reserved": bytes(32), "coinbase_branch": [a_sib, b_sib], "wtxid": w1,
             "wtxid_branch": [bytes(32)], "wtxid_index": 1}
    check("synthetic: branches of different lengths are refused though each reaches its root", refused(lambda: d.confirm_sweep(proof), "differ in length"))
    # the same with equal lengths is accepted: the witness tree two levels deep
    wroot2 = sha256d(sha256d(bytes(32) + w1) + sha256d(b"c"))
    cb2 = coinbase_bytes([b"\x00\x14" + bytes(20), WITNESS_MAGIC + sha256d(wroot2 + bytes(32))])
    root2 = sha256d(sha256d(sha256d(cb2) + a_sib) + b_sib)
    raw2 = mine(sha256d(raw), time_of(raw) + 600, 0x207fffff, b"x", merkle=root2)
    d.accept([raw2])
    proof2 = dict(proof, block=sha256d(raw2), coinbase=cb2, wtxid_branch=[bytes(32), sha256d(b"c")])
    check("synthetic: and the same shape with equal lengths is accepted", d.confirm_sweep(proof2) is None)
    # the block's depth is counted from the header it names, not from the tip's age
    check("synthetic: the height recorded is the block's, not the tip's", d.store["restore"]["confirmed"][w1.hex()]["height"] == d.tip_height)


def test_confirmation_reorgs():
    sweeps, H, B0 = founding_sweeps()
    w1 = sweeps[0][0]
    I = V["inclusion"]
    t = I["txs"][1]
    real_root = bytes.fromhex(I["merkle_root"])[::-1]
    real_w = bytes.fromhex(t["wtxid"])

    def setup(tail):
        """A regtest device on which the real block's merkle root heads a header at H + 145 and `tail` more headers follow."""
        d = epoch_device(B0, H, 144)
        d.sign_founding_sweep(real_w, H, [])
        raw = mine(d.tip.hash, d.tip_time + 600, 0x207fffff, b"real", merkle=real_root)
        d.accept([raw])
        advance(d, tail)
        proof = mainnet_proof(t, block=sha256d(raw))
        return d, proof
    d, proof = setup(5)
    check("reorg: the real block's proof is accepted at the height of its header", d.confirm_sweep(proof) is None
          and d.store["restore"]["confirmed"][real_w.hex()]["height"] == H + 145 and d.tip_height == H + 150)
    check("reorg: six deep and hv at H + 150: W allowed", d.may_sign_epoch_w() is None)
    # a reorg that leaves the block alone keeps the confirmation
    fork = fork_from(d, H + 148, 3, b"keep")
    check("reorg: a fork above the block keeps it", d.accept(fork) == "reorg" and d.store["restore"]["confirmed"] != {} and d.may_sign_epoch_w() is None)
    # a reorg that replaces it drops the confirmation, and the proof for it is refused after
    fork = fork_from(d, H + 144, d.tip_height - (H + 144) + 1, b"drop")
    check("reorg: the fork that replaces the block is heavier", d.accept(fork) == "reorg")
    check("reorg: the confirmation is gone", d.store["restore"]["confirmed"] == {} and "deep" in (d.may_sign_epoch_w() or ""))
    check("reorg: W stays refused as the fork grows", advance(d, 10) == "extended" and d.may_sign_epoch_w() is not None)
    check("reorg: the proof of the old block is refused", refused(lambda: d.confirm_sweep(proof), "not a header this device keeps"))
    # the block back in the new chain, as a header of the same merkle root: a new proof, a new height
    d2, proof2 = setup(5)
    d2.confirm_sweep(proof2)
    fork = fork_from(d2, H + 144, 7, b"again", merkle=real_root)
    d2.accept(fork)
    check("reorg: the old proof still refused after a replacement holding the same root", refused(lambda: d2.confirm_sweep(proof2), "not a header this device keeps"))
    d2.confirm_sweep(mainnet_proof(t, block=sha256d(fork[0])))
    check("reorg: the proof against the replacement counts, six deep with the fork's seven", d2.may_sign_epoch_w() is None and d2.tip_height == H + 151)
    # a confirmation older than the kept headers stays through a reorg (a run cannot start below the kept window)
    d3 = epoch_device(B0, H, 144)
    d3.sign_founding_sweep(real_w, H, [])
    raw = mine(d3.tip.hash, d3.tip_time + 600, 0x207fffff, b"real", merkle=real_root)
    d3.accept([raw])
    d3.confirm_sweep(mainnet_proof(t, block=sha256d(raw)))
    advance(d3, 200)
    check("reorg: the block is below the kept headers", d3.recs[0].height > H + 145 and len(d3.recs) == 154)
    fork = fork_from(d3, d3.tip_height - 2, 3, b"old")
    check("reorg: a shallow reorg runs", d3.accept(fork) == "reorg")
    check("reorg: the old confirmation stays", list(d3.store["restore"]["confirmed"]) == [real_w.hex()] and d3.may_sign_epoch_w() is None)
    # an extension drops nothing
    d4, proof4 = setup(5)
    d4.confirm_sweep(proof4)
    advance(d4, 3)
    check("reorg: extending the chain keeps the confirmation", d4.store["restore"]["confirmed"] != {} and d4.may_sign_epoch_w() is None)


# ---- the device that takes chain proofs instead of a stream of headers

def core_height_script(h):
    """What Bitcoin Core's CScript() << nHeight writes: OP_0, OP_1 .. OP_16, else a push of the minimal CScriptNum."""
    if h == 0:
        return b"\x00"
    if h <= 16:
        return bytes([0x50 + h])
    data = bytearray()
    n = h
    while n:
        data.append(n & 0xff)
        n >>= 8
    if data[-1] & 0x80:
        data.append(0)
    return bytes([len(data)]) + bytes(data)


def test_bip34():
    check("bip34: OP_0 is height 0", bip34_height(b"\x00") == 0)
    check("bip34: OP_1 .. OP_16 are 1 .. 16", all(bip34_height(bytes([0x50 + n])) == n for n in range(1, 17)))
    for h, push in ((17, "0111"), (127, "017f"), (128, "028000"), (255, "02ff00"), (256, "020001"), (32767, "02ff7f"), (32768, "03008000"),
                    (979800, "0358f30e"), (8388607, "03ffff7f"), (8388608, "0400008000"), (2 ** 31 - 1, "04ffffff7f")):
        check("bip34: %d is %s" % (h, push), bip34_height(bytes.fromhex(push)) == h and core_height_script(h) == bytes.fromhex(push))
    check("bip34: a push of 0x61 is the height 97, not an opcode", bip34_height(bytes.fromhex("0161")) == 97)
    # whatever follows the height push is not read
    check("bip34: the bytes after the push are free", bip34_height(bytes.fromhex("0358f30e2cfabe6d6d")) == 979800)
    ok = all(bip34_height(core_height_script(h)) == h for h in list(range(0, 600)) + [2 ** k + d for k in range(8, 31) for d in (-1, 0, 1)])
    check("bip34: Core's writer round-trips at 0 .. 599 and around every power of two to 2^30", ok)
    for name, script in (("empty", b""), ("a one-byte push of 5 (should be OP_5)", bytes.fromhex("0105")), ("a one-byte push of 16", bytes.fromhex("0110")),
                         ("a push of 0 (should be OP_0)", bytes.fromhex("0100")), ("a negative one", bytes.fromhex("0181")), ("negative zero", bytes.fromhex("0180")),
                         ("a negative two bytes", bytes.fromhex("02ffff")), ("128 with a spare 0 byte", bytes.fromhex("03800000")),
                         ("a trailing 0 byte on 127", bytes.fromhex("027f00")), ("a leading zero byte", bytes.fromhex("03010000")),
                         ("a five-byte push", bytes.fromhex("050000008000")), ("OP_PUSHDATA1", bytes.fromhex("4c0111")), ("OP_1NEGATE", b"\x4f"),
                         ("OP_RESERVED", b"\x50"), ("OP_NOP", b"\x61"), ("a push cut short", bytes.fromhex("03587f")), ("a four-byte push cut short", bytes.fromhex("04010203"))):
        try:
            bip34_height(script)
            check("bip34: refused, %s" % name, False)
        except ValueError:
            check("bip34: refused, %s" % name, True)
    # the scriptSig out of a coinbase: one input with the null prevout
    cb = coinbase_bytes([b"\x00\x14" + bytes(20)], script=core_height_script(979800) + b"xyz")
    check("coinbase_script_sig: the scriptSig of a coinbase", coinbase_script_sig(cb) == core_height_script(979800) + b"xyz")
    real = bytes.fromhex(V["inclusion"]["coinbase"])
    check("coinbase_script_sig: the real coinbase gives 979,800", bip34_height(coinbase_script_sig(real)) == 979800)
    for name, raw in (("two inputs", cb[:4] + b"\x02" + cb[5:]), ("a prevout that is not null", cb[:5] + b"\x01" + cb[6:]),
                      ("an index that is not ffffffff", cb[:37] + b"\x00" + cb[38:]), ("cut short", cb[:44]), ("empty", b"")):
        try:
            coinbase_script_sig(raw)
            check("coinbase_script_sig: refused, %s" % name, False)
        except ValueError:
            check("coinbase_script_sig: refused, %s" % name, True)


def chain_parts(X):
    return [bytes.fromhex(h) for h in X["headers"]], bytes.fromhex(X["coinbase"]), [bytes.fromhex(x) for x in X["coinbase_branch"]]


def test_chain_psbt():
    CH = V["chain"]
    headers, cb, branch = chain_parts(CH)
    value = encode_chain_proof(headers, cb, branch)
    check("psbt chain: the real proof is %d bytes" % len(value), len(value) == 2 + 144 * 80 + 1 + len(cb) + 1 + 32 * len(branch) == 12131)
    check("psbt chain: it begins with be16(144) and the first header", value[:2] == b"\x00\x90" and value[2:82] == headers[0])
    check("psbt chain: round trip", decode_chain_proof(value) == (headers, cb, branch))
    for name, size in (("sweep_chain_long", 12286), ("chain_short", 3699), ("sweep_chain", 3886)):
        check("psbt chain: %s round trips, %d bytes" % (name, size), decode_chain_proof(encode_chain_proof(*chain_parts(V[name]))) == chain_parts(V[name])
              and len(encode_chain_proof(*chain_parts(V[name]))) == size)
    for tail in (b"\x00", b"\x01\x02", bytes(32)):
        check("psbt chain: %d trailing bytes refused" % len(tail), raises(lambda: decode_chain_proof(value + tail), Refused, "after its branch"))
    short_ok = True
    for n in range(len(value)):
        short_ok = short_ok and raises(lambda: decode_chain_proof(value[:n]), Refused)
    check("psbt chain: every shorter prefix of the value is refused", short_ok)
    check("psbt chain: a header count that outruns the data is refused", raises(lambda: decode_chain_proof(b"\xff\xff" + value[2:]), Refused, "short"))
    check("psbt chain: a branch count that outruns the data is refused", raises(lambda: decode_chain_proof(value[:-1 - 32 * len(branch)] + bytes([len(branch) + 1]) + b"".join(branch)), Refused, "short"))
    # compact_size: the coinbase length in each form, and the shortest form is the only one
    for n, enc in ((0, "00"), (252, "fc"), (253, "fdfd00"), (65535, "fdffff"), (65536, "fe00000100"), (2 ** 32, "ff0000000001000000")):
        check("psbt chain: compact_size(%d)" % n, compact_size(n).hex() == enc)
    for n in (252, 253, 300, 65535, 70000):
        body = bytes(range(256)) * (n // 256 + 1)
        body = body[:n]
        check("psbt chain: a coinbase of %d bytes round trips" % n, decode_chain_proof(encode_chain_proof(headers[:2], body, branch[:3])) == (headers[:2], body, branch[:3]))
    long_form = value[:2 + 144 * 80] + b"\xfd" + len(cb).to_bytes(2, "little") + value[2 + 144 * 80 + 1:]
    check("psbt chain: a coinbase length in the three-byte form for 191 is refused", raises(lambda: decode_chain_proof(long_form), Refused, "shortest"))
    check("psbt chain: no headers, an empty coinbase and no branch decode", decode_chain_proof(b"\x00\x00\x00\x00") == ([], b"", []))


# ---- chain proofs built here: a coinbase that begins with the height, a one-transaction block, headers on it

SYNTH = Params("synth", 2 ** 255 - 1, False)                  # an easy powLimit, no retargeting
SYNTH_RT = Params("synth-retarget", 2 ** 255 - 1, True)


def synth_checkpoint(height, bits, t=1_700_000_000):
    return {"height": height, "hash": hashlib.sha256(b"fw%d" % height).digest(), "bits": bits,
            "times": [t - 6000 + 600 * i for i in range(11)], "period_start_time": 0}


_synth_cache = {}


def synth_proof(h0, bits, n=144, bits_at=None, time_at=None, script=None, tag=b"", t0=1_700_001_000, cb=None):
    """(headers, coinbase, branch): n headers mined at bits (or bits_at(i)), time t0 + 600 i (or time_at(i)), on a one-transaction
    block whose coinbase begins with the height h0."""
    key = (h0, bits, n, tag, t0)
    if bits_at is None and time_at is None and script is None and cb is None and key in _synth_cache:
        return _synth_cache[key]
    cb = coinbase_bytes([b"\x00\x14" + bytes(20)], script=core_height_script(h0) + b"\x01\x02" if script is None else script) if cb is None else cb
    root = sha256d(cb)
    prev, out = sha256d(b"synth prev" + tag), []
    for i in range(n):
        raw = mine(prev, t0 + 600 * i if time_at is None else time_at(i), bits if bits_at is None else bits_at(i), tag, merkle=root)
        out.append(raw)
        prev = sha256d(raw)
    if bits_at is None and time_at is None and script is None and key[0] == h0:
        _synth_cache[key] = (out, cb, [])
    return out, cb, []


def psnap(d):
    return (snap(d), d._tip, d.time_ok)


def pdevice(store=None, b0=0, **kw):
    return ProofDevice(MAINNET, checkpoint_of(V["positive"][0]["checkpoint"]), b0, store, owns=owns, **kw)


def sweep_proof(t, chain="sweep_chain", **over):
    p = mainnet_proof(t)
    del p["block"]
    p["headers"] = chain_parts(V[chain])[0]
    p.update(over)
    return p


def test_chain_real():
    A = V["positive"][0]
    CH, CS, SW, I = V["chain"], V["chain_short"], V["sweep_chain"], V["inclusion"]
    headers, cb, branch = chain_parts(CH)
    t = I["txs"][1]
    peak0 = decode_compact(A["checkpoint"]["bits"])[0]
    check("chain real: the vectors are 979,757 .. 979,900 and 979,800 .. 979,943 and cross the retarget",
          CH["first"] == 979757 and len(headers) == 144 and SW["first"] == 979800 and len(V["sweep_chain_long"]["headers"]) == 144
          and CH["last_hash"] == A["tip_hash"] and CS["last_hash"] == A["tip_hash"] and CH["first"] < 979776 < CH["first"] + 143
          and bip34_height(coinbase_script_sig(cb)) == 979757)
    # the work threshold, computed from the real headers: 36 blocks at the checkpoint's target
    need = CHAIN_WORK_BLOCKS * work_of(peak0)
    wk = lambda hs: sum(work_of(decode_compact(struct.unpack("<I", bytes.fromhex(x)[72:76])[0])[0]) for x in hs)
    s_hdr, s_sw = chain_parts(CS)[0], chain_parts(SW)[0]
    check("chain real: 36 headers after the retarget are short of 36 blocks of the checkpoint's work (%d of %d)" % (wk(A["headers"][-36:]), need),
          wk(A["headers"][-36:]) < need and wk(A["headers"][-38:]) < need and wk(A["headers"][-39:]) >= need and len(CS["headers"]) == 39 == len(SW["headers"]))
    check("chain real: the shortest runs are 979,862 .. 979,900 and 979,800 .. 979,838", CS["first"] == 979862 and SW["first"] == 979800
          and wk(SW["headers"]) >= need > wk(SW["headers"][:-1]))
    check("chain real: the 144-header proof has %.1f blocks of the checkpoint's work" % (wk(CH["headers"]) / work_of(peak0)),
          wk(CH["headers"]) >= need)

    # --- a proof moves hv, the tip and, only downwards, the lowest target
    d = pdevice()
    check("chain real: the firmware checkpoint is 979,700, peak target its nBits", d.hv == 979700 and d.tip_height == 979700 and d.peak_target == peak0)
    check("chain real: no stream of headers", raises(lambda: d.accept(headers), HeaderError, "chain proofs"))
    check("chain real: the owner's hour passes on the checkpoint's time", d.owner_time_check(d.tip_time // 3600 * 3600) is None and d.time_ok)
    check("chain real: the proof of 979,757 .. 979,900 is accepted", d.accept_chain(headers, cb, branch) == 979900)
    last = bytes.fromhex(A["headers"][-1])
    check("chain real: hv, tip height and tip time are the last header's", d.hv == 979900 and d.tip_height == 979900 and d.tip_time == time_of(last))
    check("chain real: a new proof clears the passed time check", not d.time_ok)
    check("chain real: the lowest target is still the checkpoint's (the retarget made blocks easier)", d.peak_target == peak0 and d.store["peak_target"] == "%x" % peak0)
    before = psnap(d)
    check("chain real: the same proof again changes nothing", d.accept_chain(headers, cb, branch) == 979900 and psnap(d) == before)
    check("chain real: the proof does not touch the days", d.store["days"] == {} and d.store["restore"] is None)
    # a store that carries the durable part to a new device
    d2 = pdevice(copy.deepcopy(d.store))
    check("chain real: hv and the peak target survive in the store, the tip does not", d2.hv == 979900 and d2.peak_target == peak0 and d2.tip_height == 979700)

    # --- the day gate on this device
    d = pdevice()
    check("chain real: before a proof, day 6,804 has not begun", "has not begun" in (d.may_sign_day("a", 6804) or ""))
    d.accept_chain(headers, cb, branch)
    check("chain real: hv 979,900 is day 6,804 (B0 0), 124 blocks in: it signs", d.may_sign_day("a", 6804) is None)
    check("chain real: the next day waits, the one before is over", "has not begun" in (d.may_sign_day("a", 6805) or "") and "is over" in (d.may_sign_day("a", 6803) or ""))
    msg = hashlib.sha256(b"tx").digest()
    check("chain real: a day signs and is recorded", d.sign_day("a", 6804, msg) is True and d.store["days"] == {"a": {"6804": msg.hex()}})
    check("chain real: a different message at that day is refused", raises(lambda: d.sign_day("a", 6804, b"\x02" * 32), Refused, "different"))
    # the host names a future day: refused, nothing recorded
    d = pdevice()
    d.accept_chain(headers, cb, branch)
    for future in (6805, 7000):
        check("chain real: the future day %d is refused" % future, raises(lambda: d.sign_day("a", future, msg), Refused, "has not begun"))
    check("chain real: and not recorded", d.store["days"] == {})

    # --- restore with the owner's hour, against the last header
    d = pdevice()
    d.accept_chain(headers, cb, branch)
    hour = d.tip_time // 3600 * 3600
    check("chain real: no restore before the hour is checked", "no owner or clock check" in d.restore(v=3)["reason"])
    check("chain real: three hours later than the tip is refused (the tip is stale)", "too old" in (d.owner_time_check(hour + 4 * 3600) or ""))
    check("chain real: an hour three before the tip is refused (earlier than the chain)", "earlier" in (d.owner_time_check(hour - 3 * 3600) or ""))
    check("chain real: the tip's hour passes", d.owner_time_check(hour) is None)
    r = d.restore(v=3)
    check("chain real: restore takes H = hv = 979,900 and t0 = 6,804", r == {"ok": True, "H": 979900, "v": 3, "t0": 6804}, r)

    # --- W on the epoch account, end to end: restore at the checkpoint, sign the sweep, a proof of 979,757 .. 979,900, then the sweep's
    # proof from 979,800, whose coinbase is the one the commitment is read from
    sweeps, _, _ = founding_sweeps()
    coin = "aa" * 32 + ":0"
    real_w = bytes.fromhex(t["wtxid"])
    d = pdevice()
    d.clock_time_check(d.tip_time)
    check("chain real: restore at the checkpoint", d.restore(v=3)["H"] == 979700)
    d.sign_founding_sweep(real_w, 979700, [coin])
    check("chain real: W refused before anything", "below H + 145" in (d.may_sign_epoch_w() or ""))
    d.accept_chain(headers, cb, branch)
    check("chain real: hv 979,900 meets the margin, the sweep is not proved", "deep" in (d.may_sign_epoch_w() or ""))
    check("chain real: the sweep's proof is accepted", d.confirm_sweep(sweep_proof(t)) is None)
    check("chain real: confirmed at 979,800, the first header's height", d.store["restore"]["confirmed"] == {real_w.hex(): {"height": 979800, "block": bytes.fromhex(I["block"])[::-1].hex()}})
    check("chain real: the sweep's headers end below hv: hv and the tip stay", d.hv == 979900 and d.tip_height == 979900)
    check("chain real: W allowed", d.may_sign_epoch_w() is None)
    # the abandon rule is Device's
    w2 = sweeps[1][0]
    stranger = ("dd" * 32 + ":0", b"\x00\x14" + bytes(20), [9000, 0, 0, 0, 5])
    twin = wallet_input("bb" * 32 + ":1", [9000, 0, 0, 0, 5])
    before = psnap(d)
    check("chain real: dust to index 0 changes nothing here either", not d.see_tx(w2, inputs=[stranger], pays_index0=True) and psnap(d) == before)
    check("chain real: a twin sweep of the wallet's coin abandons", d.see_tx(w2, inputs=[twin], pays_index0=True) and "abandoned" in (d.may_sign_epoch_w() or ""))
    # a store rolled back below the block's height does not count the confirmation
    def store():
        return {"restore": {"v": 3, "H": 979600, "t0": 0, "tried_H": None, "abandoned": False, "sweeps": [real_w.hex()], "coins": [], "confirmed": {}}}
    d = pdevice(store())
    d.confirm_sweep(sweep_proof(t))
    check("chain real: confirmed and hv 979,838: W allowed", d.hv == 979838 and d.may_sign_epoch_w() is None)
    d.store["hv"] = 979799
    check("chain real: hv below the block's height: not counted", "deep" in (d.may_sign_epoch_w() or "") and 979799 >= 979600 + 145)
    d = pdevice(store())
    d.confirm_sweep(sweep_proof(t, chain="sweep_chain_long"))
    check("chain real: the 144-header sweep proof: its last header, 979,943, is hv and the tip", d.hv == 979943 and d.tip_height == 979943 and d.may_sign_epoch_w() is None)
    d.store["hv"] = 979799
    d.store["hv"] = 979800
    check("chain real: hv at the block's height: counted", d.may_sign_epoch_w() is None)
    # other transactions of the block prove with the same headers
    d = pdevice(store())
    d.store["restore"]["sweeps"] = [x["wtxid"] for x in I["txs"]]
    check("chain real: the three proved transactions all confirm", all(d.confirm_sweep(sweep_proof(x)) is None for x in I["txs"]))

    # --- a sweep proof refused: nothing recorded, hv and the tip as they were
    d = pdevice(store())
    sh = sweep_proof(t)["headers"]
    cases = [
        ("a wtxid the device did not sign", sweep_proof(t, wtxid=bytes(range(32))), "not one this device signed"),
        ("a wrong wtxid branch", sweep_proof(t, wtxid_branch=[flip(x) if k == 4 else x for k, x in enumerate(sweep_proof(t)["wtxid_branch"])]), "witness commitment"),
        ("a wrong reserved value", sweep_proof(t, reserved=b"\x01" + bytes(31)), "witness commitment"),
        ("a wrong coinbase branch", sweep_proof(t, coinbase_branch=[flip(x) if k == 2 else x for k, x in enumerate(sweep_proof(t)["coinbase_branch"])]), "header 0's merkle root"),
        ("a chain of 979,757 as the sweep's (its first header is another block)", sweep_proof(t, headers=chain_parts(CH)[0]), "header 0's merkle root"),
        ("a chain proof of 11 headers", sweep_proof(t, headers=sh[:11]), "fewer than 12"),
        ("a chain proof one header short of the work", sweep_proof(t, headers=sh[:38]), "work is less"),
        ("a broken link in the headers", sweep_proof(t, headers=sh[:20] + [sh[20][:4] + bytes(32) + sh[20][36:]] + sh[21:]), "does not link"),
        ("a nonce changed in the headers", sweep_proof(t, headers=sh[:30] + [sh[30][:76] + bytes(4)] + sh[31:]), "proof of work"),
    ]
    before = psnap(d)
    for name, proof, text in cases:
        check("chain real: sweep proof refused, %s" % name, refused(lambda: d.confirm_sweep(proof), text) and psnap(d) == before, name)
    check("chain real: the genuine one is accepted afterwards", d.confirm_sweep(sweep_proof(t)) is None and d.hv == 979838)
    check("chain real: no proof for no live account", refused(lambda: pdevice().confirm_sweep(sweep_proof(t)), "no live"))

    # --- each check broken on real data: refused, nothing recorded
    cb_flip = flip(cb, 42 + 2)                                    # a byte of the height push
    times = [time_of(h) for h in headers]
    med40 = sorted(times[29:40])[5]
    bits30 = struct.unpack("<I", headers[30][72:76])[0]
    cases = [
        ("11 headers", (headers[:11], cb, branch), "fewer than 12"),
        ("no headers", ([], cb, branch), "fewer than 12"),
        ("36 headers of the real proof (short of the work)", (headers[:36], cb, branch), "work is less"),
        ("the shortest real run, one header short", (s_hdr[:38], bytes.fromhex(CS["coinbase"]), [bytes.fromhex(x) for x in CS["coinbase_branch"]]), "work is less"),
        ("a header of 79 bytes", ([headers[0][:-1]] + headers[1:], cb, branch), "79 bytes"),
        ("a wrong coinbase branch", (headers, cb, [flip(x) if k == 5 else x for k, x in enumerate(branch)]), "header 0's merkle root"),
        ("a branch cut", (headers, cb, branch[:-1]), "header 0's merkle root"),
        ("the coinbase's height altered", (headers, cb_flip, branch), "header 0's merkle root"),
        ("the coinbase of another block", (headers, bytes.fromhex(I["coinbase"]), [bytes.fromhex(x) for x in I["coinbase_branch"]]), "header 0's merkle root"),
        ("a broken link", (headers[:50] + [headers[50][:4] + bytes(32) + headers[50][36:]] + headers[51:], cb, branch), "header 50 does not link"),
        ("a header dropped and the end repeated", (headers[:50] + headers[51:] + [headers[-1]], cb, branch), "does not link"),
        ("a nonce changed", (headers[:60] + [headers[60][:76] + bytes([headers[60][76] ^ 1]) + headers[60][77:]] + headers[61:], cb, branch), "header 60: proof of work"),
        ("nBits changed mid-period (to an easier target)", (headers[:30] + [headers[30][:72] + struct.pack("<I", bits30 + 1) + headers[30][76:]] + headers[31:], cb, branch),
         "header 30: nBits changes at 979787"),
        ("a timestamp at the median", (headers[:40] + [headers[40][:68] + struct.pack("<I", med40) + headers[40][72:]] + headers[41:], cb, branch), "header 40: timestamp"),
        ("nBits with a negative sign", (headers[:5] + [headers[5][:72] + struct.pack("<I", 0x1780f0a3) + headers[5][76:]] + headers[6:], cb, branch), "not a valid target"),
    ]
    d = pdevice()
    before = psnap(d)
    for name, args, text in cases:
        check("chain real: refused, %s" % name, raises(lambda: d.accept_chain(*args), Refused, text) and psnap(d) == before, name)
    # the work threshold on real data: the 144 headers carry 135 blocks of the checkpoint's work
    cs_cb, cs_br = bytes.fromhex(CS["coinbase"]), [bytes.fromhex(x) for x in CS["coinbase_branch"]]
    d = pdevice()
    check("chain real: the shortest real run (39 headers, 979,862 .. 979,900) is accepted, and the lowest target stays the checkpoint's",
          d.accept_chain(s_hdr, cs_cb, cs_br) == 979900 and d.hv == 979900 and d.peak_target == peak0)
    for den, ok in ((3, True), (4, False), (8, False)):
        d = pdevice()
        d.store["peak_target"] = "%x" % (peak0 // den)
        before = psnap(d)
        if ok:
            check("chain real: with the lowest target a %dth of the checkpoint's the 144 headers still suffice" % den, d.accept_chain(headers, cb, branch) == 979900)
        else:
            check("chain real: with the lowest target a %dth of the checkpoint's the 144 headers do not" % den,
                  raises(lambda: d.accept_chain(headers, cb, branch), Refused, "work is less") and psnap(d) == before)
    # the powLimit: mainnet's, so the regtest difficulty is not a valid target
    check("chain real: a header with regtest nBits is not a valid target on mainnet", raises(lambda: pdevice().accept_chain(
        *synth_proof(979757, 0x207fffff)), Refused, "not a valid target"))
    # the hole this closes: a forged run of regtest difficulty that names a future height
    d = pdevice()
    before = psnap(d)
    forged = synth_proof(979757 + 144 * 30, 0x207fffff)
    check("chain real: the forged run is refused and nothing moves", raises(lambda: d.accept_chain(*forged), Refused) and psnap(d) == before
          and d.hv == 979700 and raises(lambda: d.sign_day("a", 6804 + 30, msg), Refused, "has not begun") and d.store["days"] == {})


def test_chain_synthetic():
    # --- a coinbase that does not carry the height right, with every hash relation holding
    cp = synth_checkpoint(4000, 0x201fffff)
    for name, script, text in (("non-minimal", bytes.fromhex("0105") + b"xx", "OP_0 to OP_16"), ("negative", bytes.fromhex("0181") + b"xx", "negative"),
                               ("a padded push", bytes.fromhex("03800000") + b"xx", "more bytes"), ("no push", b"\x61xx", "begin with a push"),
                               ("empty", b"", "empty")):
        d = ProofDevice(SYNTH, cp, 0)
        check("synth: a coinbase height that is %s is refused" % name, raises(lambda: d.accept_chain(*synth_proof(0, 0x201fffff, script=script)), Refused, text) and d.hv == 4000)
    d = ProofDevice(SYNTH, cp, 0)
    check("synth: a coinbase with two inputs is refused", raises(lambda: d.accept_chain(*synth_proof(0, 0x201fffff, cb=coinbase_bytes([b"\x51"])[:4] + b"\x02" + coinbase_bytes([b"\x51"])[5:])),
                                                                 Refused, "null prevout"))
    check("synth: a proof whose heights are right is accepted, heights from the scriptSig", d.accept_chain(*synth_proof(5000, 0x201fffff)) == 5143 and d.hv == 5143)
    for h in (1, 16, 17, 500, 2 ** 23, 2 ** 23 + 5):
        d = ProofDevice(SYNTH, cp, 0)
        check("synth: the height %d is read from the scriptSig" % h, d.accept_chain(*synth_proof(h, 0x201fffff)) == h + 143)

    # --- the median: header 10 is free, header 11 must beat the median of 0 .. 10, and so on
    def times_with(i_bad, value):
        return lambda i: value if i == i_bad else 1_700_001_000 + 600 * i
    d = ProofDevice(SYNTH, cp, 0)
    check("synth: header 10 may be early", d.accept_chain(*synth_proof(5000, 0x201fffff, time_at=times_with(10, 1_700_000_000))) == 5143)
    for i_bad, name in ((11, "header 11"), (12, "header 12")):
        base = [1_700_001_000 + 600 * i for i in range(144)]
        m = sorted(base[i_bad - 11:i_bad])[5]
        d = ProofDevice(SYNTH, cp, 0)
        check("synth: %s at the median is refused" % name, raises(lambda: d.accept_chain(*synth_proof(5000, 0x201fffff, time_at=times_with(i_bad, m))), Refused,
                                                                    "header %d: timestamp" % i_bad))
        d = ProofDevice(SYNTH, cp, 0)
        check("synth: %s one above the median is accepted" % name, d.accept_chain(*synth_proof(5000, 0x201fffff, time_at=times_with(i_bad, m + 1))) == 5143)

    # --- retarget: a factor of four either way, only at a multiple of 2016
    cp_rt = synth_checkpoint(8000, 0x201fffff)
    at_boundary = lambda new: (lambda i: 0x201fffff if i < 30 else new)           # headers 8034 .. 8177, the retarget at 8064 = header 30
    for new, ok, name in ((0x207ffffc, True, "exactly four times easier"), (0x207ffffd, False, "just beyond four times easier"),
                          (0x2007ffff, True, "Core's quarter, rounded as GetCompact does"), (0x2007fffe, False, "just below a quarter"),
                          (0x201fffff, True, "no change at a retarget"), (0x201ffff0, True, "a little harder")):
        d = ProofDevice(SYNTH_RT, cp_rt, 0)
        h, c, b = synth_proof(8034, 0x201fffff, bits_at=at_boundary(new))
        if ok:
            check("synth retarget: %s is accepted" % name, d.accept_chain(h, c, b) == 8177)
        else:
            check("synth retarget: %s is refused" % name, raises(lambda: d.accept_chain(h, c, b), Refused, "factor of four") and d.hv == 8000)
    d = ProofDevice(SYNTH_RT, cp_rt, 0)
    check("synth retarget: nBits changing one header off the retarget height is refused",
          raises(lambda: d.accept_chain(*synth_proof(8034, 0x201fffff, bits_at=lambda i: 0x201fffff if i < 31 else 0x201ffffe)), Refused, "not a retarget height"))
    d = ProofDevice(SYNTH_RT, cp_rt, 0)
    check("synth retarget: nor one header before it", raises(lambda: d.accept_chain(*synth_proof(8034, 0x201fffff, bits_at=lambda i: 0x201fffff if i < 29 else 0x201ffffe)), Refused, "header 29"))
    d = ProofDevice(SYNTH, cp_rt, 0)
    check("synth retarget: on a chain that never retargets, the boundary changes nothing allowed",
          raises(lambda: d.accept_chain(*synth_proof(8034, 0x201fffff, bits_at=at_boundary(0x201ffff0))), Refused, "not a retarget height"))
    # a target above powLimit, zero, overflow, in header 0 (the proof is refused before it reaches the next)
    h, c, b = synth_proof(8034, 0x201fffff)
    for name, bits in (("above powLimit", 0x2100ffff), ("zero", 0x20000000), ("overflowing", 0xff123456)):
        d = ProofDevice(SYNTH, cp_rt, 0)
        raw = struct.pack("<i32s32sIII", 0x20000000, bytes(32), sha256d(c), 1_700_001_000, bits, 0)
        check("synth: nBits %s is not a valid target" % name, raises(lambda: d.accept_chain([raw] + h[1:], c, b), Refused, "header 0: nBits"))

    # --- the work: the headers' work adds up to 36 blocks at the lowest target the device has accepted (kept durably, lowered only)
    # The bound is work, not the difficulty of each header: one hard header and many easy ones with the same total are the same to it.
    def work_at(bits):
        return work_of(decode_compact(bits)[0])

    def peak_with_work(v):
        """A target whose work, 2^256 // (target + 1), is exactly v."""
        t = (1 << 256) // v - 1
        for c in range(t - 3, t + 4):
            if work_of(c) == v:
                return c
        raise AssertionError("no target with work %d" % v)
    X = 0x1f6fffff
    wX = work_at(X)
    Y = next(b for b in range(X + 1, X + 5000) if work_at(b) == wX - 1)
    check("work: a header at nBits %08x has one unit less work than one at %08x" % (Y, X), work_at(Y) == wX - 1 and decode_compact(Y)[0] <= 4 * decode_compact(X)[0])
    n = 72                                                           # 36 * 2 blocks' worth of work per header at the threshold's target
    peak = peak_with_work(2 * wX)
    check("work: the threshold is exactly the 72 headers' work", CHAIN_WORK_BLOCKS * work_of(peak) == n * wX)
    h0 = 4 * 2016 - (n - 1)                                          # the last header is at the retarget height 8064
    cp_w = synth_checkpoint(5000, X)
    run_x = synth_proof(h0, X, n=n)
    run_y = synth_proof(h0, X, n=n, bits_at=lambda i: Y if i == n - 1 else X)
    d = ProofDevice(SYNTH_RT, cp_w, 0)
    d.store["peak_target"] = "%x" % peak
    before = psnap(d)
    check("work: one unit short of the threshold is refused, with nothing recorded", raises(lambda: d.accept_chain(*run_y), Refused, "work is less") and psnap(d) == before)
    check("work: exactly the threshold is accepted", d.accept_chain(*run_x) == h0 + n - 1)
    # eleven headers are refused with work to spare, twelve go through
    d = ProofDevice(SYNTH, cp_w, 0)
    d.store["peak_target"] = "%x" % SYNTH.pow_limit                  # a lowest target so easy that 36 blocks of it are 72 units of work
    h11, c11, b11 = synth_proof(6000, X, n=11)
    check("work: 11 headers with 50 times the work needed are refused", 11 * wX >= 50 * CHAIN_WORK_BLOCKS * work_of(SYNTH.pow_limit)
          and raises(lambda: d.accept_chain(h11, c11, b11), Refused, "fewer than 12") and psnap(d)[0][1]["restore"] is None)
    check("work: 12 headers go through", MIN_CHAIN_HEADERS == 12 and d.accept_chain(*synth_proof(6000, X, n=12)) == 6011)
    d = ProofDevice(SYNTH, cp_w, 0)
    d.store["peak_target"] = "%x" % SYNTH.pow_limit
    check("work: and 13 go through", d.accept_chain(*synth_proof(6100, X, n=13)) == 6112)

    # --- the lowest target starts at the checkpoint's, and a harder proof lowers it, durably; the old threshold is then too low
    P0, T1 = 0x1f7fffff, 0x1f1fffff                                  # the checkpoint's nBits and a run four times harder
    cp_h = synth_checkpoint(4000, P0)
    d = ProofDevice(SYNTH, cp_h, 0)
    check("peak: the lowest target starts at the checkpoint's", d.peak_target == decode_compact(P0)[0] and d.store["peak_target"] == "%x" % d.peak_target)
    check("peak: 36 headers at the checkpoint's own target are exactly its threshold, and accepted", d.accept_chain(*synth_proof(5000, P0, n=36)) == 5035
          and d.peak_target == decode_compact(P0)[0])
    check("peak: 35 are not", raises(lambda: ProofDevice(SYNTH, cp_h, 0).accept_chain(*synth_proof(5000, P0, n=35)), Refused, "work is less"))
    d = ProofDevice(SYNTH, cp_h, 0)
    check("peak: a run four times harder is accepted", d.accept_chain(*synth_proof(5000, T1, n=40)) == 5039)
    check("peak: it lowers the lowest target to its own, durably", d.peak_target == decode_compact(T1)[0] and d.store["peak_target"] == "%x" % d.peak_target)
    old = ProofDevice(SYNTH, cp_h, 0)
    h40 = synth_proof(6000, P0, n=40)
    check("peak: 40 headers at the old target carry the old threshold's work (a fresh device takes them)", old.accept_chain(*h40) == 6039)
    before = psnap(d)
    check("peak: ... the ratcheted device refuses them: work above the old threshold, below the new", raises(lambda: d.accept_chain(*h40), Refused, "work is less") and psnap(d) == before)
    d_new = ProofDevice(SYNTH, cp_h, 0, copy.deepcopy(d.store))
    check("peak: kept in the store, a new device refuses them too", raises(lambda: d_new.accept_chain(*h40), Refused, "work is less"))
    check("peak: 150 headers at the old target carry the new threshold's work and go through", d.accept_chain(*synth_proof(6000, P0, n=150)) == 6149 and d.peak_target == decode_compact(T1)[0])
    # an easier accepted run never raises the lowest target
    d = ProofDevice(SYNTH, cp_h, 0)
    d.accept_chain(*synth_proof(5000, T1, n=40))
    d.accept_chain(*synth_proof(6000, 0x1f3fffff, n=100))
    check("peak: an easier accepted run leaves the lowest target alone", d.peak_target == decode_compact(T1)[0])
    # a run in which the first headers are harder than the rest sets its lowest from the hardest
    d = ProofDevice(SYNTH_RT, synth_checkpoint(5000, 0x201fffff), 0)
    d.accept_chain(*synth_proof(8034, 0x201fffff, bits_at=lambda i: 0x201fffff if i < 30 else 0x2007ffff))
    check("peak: the lowest target of a run is its hardest header", d.peak_target == decode_compact(0x2007ffff)[0])
    # a refused proof lowers nothing
    d = ProofDevice(SYNTH, cp_h, 0)
    check("peak: a proof that fails for another reason lowers nothing", raises(lambda: d.accept_chain(*synth_proof(5000, T1, n=40, time_at=lambda i: 1_700_001_000 + 600 * i if i != 20 else 0)), Refused, "header 20")
          and d.peak_target == decode_compact(P0)[0])

    # --- liveness: difficulty falls to 1/16 of the lowest target seen, over retargets, and a long enough proof still goes through
    # (a per-header floor of four times the lowest target would have refused every one of these after the second retarget)
    T = 0x1f1fffff
    d = ProofDevice(SYNTH_RT, synth_checkpoint(8000, T), 0)
    t_T, t_4, t_16 = T, 0x1f7ffffc, 0x2001ffff                        # the target, four times it, sixteen times it (rounded down)
    check("liveness: the three targets are 1x, 4x and 16x", decode_compact(t_4)[0] == 4 * decode_compact(T)[0] and 15 * decode_compact(T)[0] < decode_compact(t_16)[0] <= 16 * decode_compact(T)[0])
    check("liveness: a first proof at the lowest target", d.accept_chain(*synth_proof(6000, T, n=40)) == 6039)
    check("liveness: a proof across the retarget at 8,064 to four times easier", d.accept_chain(*synth_proof(8064 - 100, T, n=200, bits_at=lambda i: T if i < 100 else t_4)) == 8163)
    check("liveness: a proof across the retarget at 10,080 to sixteen times easier", d.accept_chain(*synth_proof(10080 - 100, t_4, n=700, bits_at=lambda i: t_4 if i < 100 else t_16)) == 10679)
    p16 = synth_proof(12000, t_16, n=600)
    check("liveness: 600 headers at sixteen times the lowest target carry its 36 blocks and are accepted", d.accept_chain(*p16) == 12599 and d.peak_target == decode_compact(T)[0])
    before = psnap(d)
    check("liveness: 300 headers there are not enough", raises(lambda: d.accept_chain(*synth_proof(14000, t_16, n=300)), Refused, "work is less") and psnap(d) == before)
    check("liveness: nor are 144, the old fixed length", raises(lambda: d.accept_chain(*synth_proof(14000, t_16, n=144)), Refused, "work is less"))

    # --- the original hole: a run of regtest difficulty that names a future day
    d = ProofDevice(SYNTH, cp_h, 0)
    future = 144 * 400 + 20
    t = 400
    msg = hashlib.sha256(b"tx").digest()
    check("hole: the day is not open", "has not begun" in (d.may_sign_day("a", t) or ""))
    before = psnap(d)
    check("hole: a forged run of 144 headers at regtest difficulty is refused", raises(lambda: d.accept_chain(*synth_proof(future, 0x207fffff)), Refused, "work is less") and psnap(d) == before)
    check("hole: the day is refused and not recorded", raises(lambda: d.sign_day("a", t, msg), Refused, "has not begun") and d.store["days"] == {} and d.hv == 4000)
    # The intended bound is work, not per-header difficulty: this many regtest-difficulty headers carry 36 blocks' work at the checkpoint's
    # target, and the device takes them. They cost the same to mine as 36 headers at the checkpoint's difficulty.
    easy_n = -(-CHAIN_WORK_BLOCKS * work_at(P0) // work_at(0x207fffff))
    check("hole: %d headers at regtest difficulty have the work of 36 headers at the checkpoint's" % easy_n, easy_n * work_at(0x207fffff) >= CHAIN_WORK_BLOCKS * work_at(P0)
          and (easy_n - 1) * work_at(0x207fffff) < CHAIN_WORK_BLOCKS * work_at(P0))
    check("hole: so many easy headers are accepted (the bound is their cost)", d.accept_chain(*synth_proof(future, 0x207fffff, n=easy_n)) == future + easy_n - 1)
    d = ProofDevice(SYNTH, cp_h, 0)
    check("hole: 36 headers at the checkpoint's own difficulty are taken, and the day opens", d.accept_chain(*synth_proof(future, P0, n=36)) == future + 35
          and d.may_sign_day("a", t) is None)

    # --- the tip and the time check
    cp_f = synth_checkpoint(4000, 0x201fffff)
    d = ProofDevice(SYNTH, cp_f, 0)
    check("tip: the checkpoint's last timestamp until a proof", d.tip_time == cp_f["times"][-1] and d.owner_time_check(cp_f["times"][-1] // 3600 * 3600) is None and d.time_ok)
    h, c, b = synth_proof(5000, 0x201fffff)
    d.accept_chain(h, c, b)
    check("tip: the last header's timestamp, and the check is cleared", d.tip_time == time_of(h[-1]) and d.tip_height == 5143 and not d.time_ok)
    d.owner_time_check(time_of(h[-1]) // 3600 * 3600)
    h2, c2, b2 = synth_proof(4500, 0x201fffff, tag=b"old", t0=1_700_000_000)
    d.accept_chain(h2, c2, b2)
    check("tip: an older proof does not move the tip back, or clear the check", d.tip_height == 5143 and d.tip_time == time_of(h[-1]) and d.time_ok and d.hv == 5143)
    check("tip: hv never falls", d.hv == 5143)


def main():
    test_compact()
    test_real_runs()
    test_negative()
    test_regtest_reorgs()
    test_retarget_reorg()
    test_time_checks()
    test_day_gate()
    test_restore()
    test_epoch()
    test_abandon_rule()
    test_inclusion_mainnet()
    test_inclusion_old_block()
    test_inclusion_synthetic()
    test_confirmation_reorgs()
    test_bip34()
    test_chain_psbt()
    test_chain_real()
    test_chain_synthetic()
    print("TOTAL %d/%d passed (%d positive runs, %d negative cases)" % (total - len(fails), total, len(V["positive"]), len(V["negative"])))
    return not fails


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
