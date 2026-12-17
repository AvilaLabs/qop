"""Reference model of a signing device's own chain view and signing policy (bip/qop.md section 8, bip/qop-wallet.md sections 1, 4
and 6). Pure Python, hashlib only. Nothing here signs: the gates return the reason for a refusal, or None, and the two actions
that must record before a signature leaves (sign_day, sign_founding_sweep) take the signer as a callback.

Three parts.
  HeaderChain  validates 80-byte headers by Bitcoin's consensus rules (links, nBits as Core's SetCompact and CalculateNextWorkRequired
               define them, proof of work, median time past), follows the heaviest run it has seen and keeps hv, the highest
               height it has ever validated, which never falls.
  Device       adds the owner's or a clock's check of the tip's age, the day gate of the dated form, the restore (restore block H,
               device index v) and the rules for signing W on the restore's epoch account.
  A store      the durable part, a plain dict of JSON values (hv, days signed, the restore record). Tests snapshot it with deepcopy.
               A device is expected to write it before it releases a signature; a store rolled back from outside is the caller's to
               detect.

A confirmation of the device's own founding sweep is proved to the device, not reported: the host gives the block's hash (a header
the device kept), the block's coinbase without witness data and its witness reserved value, the coinbase's merkle branch to the
header's merkle root, and the sweep's wtxid with its branch to the witness root that the coinbase commits to (BIP 141). The height
is the header's own. For a block older than the headers the device keeps, the host adds every header from that block up to a kept
one, and the device checks only their links: the kept header commits to the rest by hash. The device abandons the epoch account only for a transaction that spends a coin of the wallet, so a payment to
index 0 by someone else changes nothing; which inputs are the wallet's it decides from the seed (the `owns` callable).
"""
import hashlib
import struct


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


BLOCKS_PER_DAY = 144
RETARGET_INTERVAL = 2016
TARGET_TIMESPAN = 14 * 24 * 60 * 60              # nPowTargetTimespan, two weeks
KEPT = 144                                       # headers a reorg may reach back over
MTP_SPAN = 11
HEADROOM = 7200                                  # two hours, the age bound of the time checks
FOUNDING_MARGIN = BLOCKS_PER_DAY + 1             # W on an epoch account waits for hv >= H + 145
DAY_MARGIN = 6                                   # a day's key signs from T(t) + 6
CONFIRMATIONS = 6
MIN_CHAIN_HEADERS = 12                           # a chain proof has at least this many headers (the first 11 have no median to beat)
CHAIN_WORK_BLOCKS = 36                           # and the work of this many blocks at the lowest target the device has accepted
RETARGET_FACTOR = 4                              # a retarget moves the target by at most this factor


class HeaderError(Exception):
    """A header or a run of headers the device refuses. No state has changed."""


class Refused(Exception):
    """An action the device refuses; the reason is the message. Nothing has been recorded."""


# ---- compact targets, as Bitcoin Core's arith_uint256 SetCompact / GetCompact

def decode_compact(bits):
    """(target, negative, overflow) as SetCompact computes them."""
    size, word = bits >> 24, bits & 0x007fffff
    if size <= 3:
        word >>= 8 * (3 - size)
    target = word if size <= 3 else word << (8 * (size - 3))
    negative = word != 0 and bool(bits & 0x00800000)
    overflow = word != 0 and (size > 34 or (word > 0xff and size > 33) or (word > 0xffff and size > 32))
    return target, negative, overflow


def encode_compact(target):
    """GetCompact of a non-negative target."""
    size = (target.bit_length() + 7) // 8
    compact = target << (8 * (3 - size)) if size <= 3 else target >> (8 * (size - 3))
    compact &= 0xffffffff
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    return compact | size << 24


def work_of(target):
    """The work of one header at this target: 2^256 // (target + 1)."""
    return (1 << 256) // (target + 1)


class Params:
    def __init__(self, name, pow_limit, retarget):
        self.name, self.pow_limit, self.retarget = name, pow_limit, retarget


MAINNET = Params("mainnet", 0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff, True)
REGTEST = Params("regtest", 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff, False)


def next_work_required(prev_bits, prev_time, first_time, pow_limit):
    """CalculateNextWorkRequired: prev is the block before the retarget block, first the block 2015 earlier (height - 2016)."""
    timespan = min(max(prev_time - first_time, TARGET_TIMESPAN // 4), TARGET_TIMESPAN * 4)
    new = decode_compact(prev_bits)[0] * timespan // TARGET_TIMESPAN
    return encode_compact(min(new, pow_limit))


def parse_header(raw):
    if len(raw) != 80:
        raise HeaderError("header is %d bytes, not 80" % len(raw))
    version, prev, merkle, time, bits, nonce = struct.unpack("<i32s32sIII", raw)
    return {"hash": sha256d(raw), "prev": prev, "merkle": merkle, "time": time, "bits": bits}


def merkle_climb(leaf, branch, index):
    """The root a leaf reaches by its merkle branch at the given index (bit k of the index says whether the sibling at level k is on
    the right). Returns (root, index with the used bits shifted out): a non-zero rest means the index is too big for the branch."""
    h = leaf
    for sib in branch:
        h = sha256d(h + sib) if index & 1 == 0 else sha256d(sib + h)
        index >>= 1
    return h, index


WITNESS_MAGIC = bytes.fromhex("6a24aa21a9ed")        # OP_RETURN, push of 36 bytes, 0xaa21a9ed: BIP 141's witness commitment header


def tx_outputs(raw):
    """The scriptPubKeys of a transaction serialized without witness data. Raises ValueError if it is not one such transaction."""
    try:
        i = 4

        def varint():
            nonlocal i
            n = raw[i]
            i += 1
            if n >= 0xfd:
                size = {0xfd: 2, 0xfe: 4, 0xff: 8}[n]
                n = int.from_bytes(raw[i:i + size], "little")
                i += size
            return n
        n_in = varint()
        for _ in range(n_in):
            i += 36
            n = varint()
            i += n + 4
        out = []
        for _ in range(varint()):
            i += 8
            n = varint()
            out.append(raw[i:i + n])
            i += n
        i += 4
        if i != len(raw):
            raise ValueError("the bytes are not one transaction")
        return out
    except IndexError:
        raise ValueError("truncated")


def coinbase_script_sig(raw):
    """The scriptSig of a coinbase transaction serialized without witness data: one input, the null prevout. Raises ValueError."""
    try:
        if raw[4] != 1 or raw[5:41] != bytes(32) + b"\xff" * 4:
            raise ValueError("not a coinbase: one input with the null prevout")
        n = raw[41]
        if n >= 0xfd:
            raise ValueError("a scriptSig of 253 bytes or more")
        script = raw[42:42 + n]
        if len(script) != n:
            raise ValueError("truncated")
        return script
    except IndexError:
        raise ValueError("truncated")


def bip34_height(script):
    """The height a coinbase scriptSig begins with, as Bitcoin Core's CScript() << nHeight writes it: OP_0 for 0, OP_1 .. OP_16 for 1
    to 16, else a push of the minimal little-endian CScriptNum, 1 to 4 bytes. Anything else, a negative number and a non-minimal
    push included, raises ValueError."""
    if not script:
        raise ValueError("the scriptSig is empty")
    op = script[0]
    if op == 0x00:
        return 0
    if 0x51 <= op <= 0x60:
        return op - 0x50
    if not 1 <= op <= 4:
        raise ValueError("the scriptSig does not begin with a push of 1 to 4 bytes")
    data = script[1:1 + op]
    if len(data) != op:
        raise ValueError("the push is cut short")
    if data[-1] & 0x80:
        raise ValueError("a negative height")
    if data[-1] == 0 and (op == 1 or not data[-2] & 0x80):
        raise ValueError("a height pushed with more bytes than it needs")
    n = int.from_bytes(data, "little")
    if n <= 16:
        raise ValueError("a height of 16 or less must be OP_0 to OP_16")
    return n


def compact_size(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def encode_chain_proof(headers, coinbase, branch):
    """The value of PSBT_GLOBAL_QOP_CHAIN: be16(k) || k headers || compact_size(n) || coinbase || byte(d) || d hashes."""
    assert all(len(h) == 80 for h in headers) and all(len(x) == 32 for x in branch) and len(headers) < 1 << 16 and len(branch) < 256
    return (len(headers).to_bytes(2, "big") + b"".join(headers) + compact_size(len(coinbase)) + coinbase + bytes([len(branch)])
            + b"".join(branch))


def decode_chain_proof(value):
    """(headers, coinbase, branch) of a PSBT_GLOBAL_QOP_CHAIN value. Raises Refused for short data, trailing bytes or a compact_size
    that is not the shortest form. The header count is the caller's to check."""
    i = 0

    def take(n, what):
        nonlocal i
        if n < 0 or i + n > len(value):
            raise Refused("the chain proof is short: %s" % what)
        out = value[i:i + n]
        i += n
        return out
    k = int.from_bytes(take(2, "header count"), "big")
    headers = [take(80, "header %d" % n) for n in range(k)]
    first = take(1, "coinbase length")[0]
    size = {0xfd: 2, 0xfe: 4, 0xff: 8}.get(first)
    n = first if size is None else int.from_bytes(take(size, "coinbase length"), "little")
    if size is not None and n < {2: 0xfd, 4: 0x10000, 8: 0x100000000}[size]:
        raise Refused("the coinbase length is not in its shortest form")
    coinbase = take(n, "coinbase")
    d = take(1, "branch length")[0]
    branch = [take(32, "branch hash %d" % x) for x in range(d)]
    if i != len(value):
        raise Refused("the chain proof has %d bytes after its branch" % (len(value) - i))
    return headers, coinbase, branch


class Rec:
    """What the device keeps of one validated header."""
    __slots__ = ("height", "hash", "bits", "time", "cum", "merkle")

    def __init__(self, height, hash_, bits, time, cum, merkle=None):
        self.height, self.hash, self.bits, self.time, self.cum, self.merkle = height, hash_, bits, time, cum, merkle

    def key(self):
        return (self.height, self.hash, self.bits, self.time, self.cum, self.merkle)


class HeaderChain:
    """Header validation and the heaviest-run rule.

    checkpoint: {"height", "hash", "bits", "times", "period_start_time"} with hash as in the header's prev field (internal byte
    order), times the timestamps of the 11 headers ending at height (oldest first) and period_start_time the timestamp of the first
    block of the retarget period that height lies in. An optional "prev_period_start_time" is needed only when height lies within
    144 headers past a period start and a reorg may reach back over it. Work counts from the checkpoint (zero there)."""

    def __init__(self, params, checkpoint, store=None):
        self.params = params
        self.store = {} if store is None else store
        h, times = checkpoint["height"], checkpoint["times"]
        assert len(times) == MTP_SPAN
        self.recs = [Rec(h - MTP_SPAN + 1 + i, None, None, t, 0) for i, t in enumerate(times[:-1])]
        self.recs.append(Rec(h, checkpoint["hash"], checkpoint["bits"], times[-1], 0))
        self.periods = {}
        if params.retarget:
            start = h // RETARGET_INTERVAL * RETARGET_INTERVAL
            self.periods[start] = checkpoint["period_start_time"]
            if "prev_period_start_time" in checkpoint:
                self.periods[start - RETARGET_INTERVAL] = checkpoint["prev_period_start_time"]
        self.store["hv"] = max(self.store.get("hv", h), h)

    @property
    def tip(self):
        return self.recs[-1]

    @property
    def tip_height(self):
        return self.recs[-1].height

    @property
    def tip_time(self):
        return self.recs[-1].time

    @property
    def hv(self):
        return self.store["hv"]

    def state(self):
        """Everything accept may change, as a comparable value."""
        return (tuple(r.key() for r in self.recs), tuple(sorted(self.periods.items())), self.store["hv"])

    def _check_run(self, parents, run):
        """Validate run (parsed headers) on top of parents (the records up to the fork parent). Returns (records, periods)."""
        view = list(parents)
        periods = {k: v for k, v in self.periods.items() if k <= view[-1].height}
        pow_limit = self.params.pow_limit
        for n, hd in enumerate(run):
            prev = view[-1]
            height = prev.height + 1
            if hd["prev"] != prev.hash:
                raise HeaderError("header %d does not connect to the one before it" % n)
            target, negative, overflow = decode_compact(hd["bits"])
            if negative or overflow or target == 0 or target > pow_limit:
                raise HeaderError("header %d: nBits %08x is not a valid target" % (n, hd["bits"]))
            if self.params.retarget and height % RETARGET_INTERVAL == 0:
                first = periods.get(height - RETARGET_INTERVAL)
                if first is None:
                    raise HeaderError("header %d: the start of the period it closes is not kept" % n)
                expected = next_work_required(prev.bits, prev.time, first, pow_limit)
            else:
                expected = prev.bits
            if hd["bits"] != expected:
                raise HeaderError("header %d: nBits %08x, expected %08x" % (n, hd["bits"], expected))
            times = sorted(r.time for r in view[-MTP_SPAN:])
            if hd["time"] <= times[len(times) // 2]:
                raise HeaderError("header %d: timestamp %d is not above the median time past %d" % (n, hd["time"], times[len(times) // 2]))
            if int.from_bytes(hd["hash"], "little") > target:
                raise HeaderError("header %d: proof of work fails" % n)
            view.append(Rec(height, hd["hash"], hd["bits"], hd["time"], prev.cum + work_of(target), hd["merkle"]))
            if self.params.retarget and height % RETARGET_INTERVAL == 0:
                periods[height] = hd["time"]
        return view, periods

    def accept(self, headers):
        """Take a run of 80-byte headers whose first one's prev is the tip or one of the last 144 headers. Returns "extended" (the
        run builds on the tip), "reorg" (it replaces the tip's last headers with more work) or "not_heavier" (valid, not adopted).
        Any fault raises HeaderError and changes nothing; so does a run without more work than the tip."""
        run = [parse_header(raw) for raw in headers]
        if not run:
            raise HeaderError("no headers")
        window = self.recs[-KEPT:]
        pi = next((i for i, r in enumerate(window) if r.hash is not None and r.hash == run[0]["prev"]), None)
        if pi is None:
            raise HeaderError("the first header's parent is neither the tip nor among the last %d headers" % KEPT)
        parent = window[pi]
        keep = self.recs[:len(self.recs) - (len(window) - 1 - pi)]
        view, periods = self._check_run(keep, run)
        if view[-1].cum <= self.tip.cum:
            return "not_heavier"
        extends = parent is self.tip
        tip_period = view[-1].height // RETARGET_INTERVAL * RETARGET_INTERVAL
        self.recs = view[-(KEPT + MTP_SPAN - 1):]
        self.periods = {k: v for k, v in periods.items() if tip_period - RETARGET_INTERVAL <= k <= tip_period}
        self.store["hv"] = max(self.store["hv"], view[-1].height)
        return "extended" if extends else "reorg"


class Device(HeaderChain):
    """The device. b0 is the height of the first block of the deployment (the dated form's day 0 and the epoch path's origin)."""

    def __init__(self, params, checkpoint, b0, store=None, owns=None):
        """owns(spk, path) -> bool is the device's own derivation: whether the wallet's seed derives, at the path the host names, the
        scriptPubKey spk. With none, no input is the wallet's and see_tx never abandons for a stranger's transaction."""
        super().__init__(params, checkpoint, store)
        self.b0 = b0
        self.owns = owns
        self.store.setdefault("days", {})            # address -> {day: message hash hex}
        self.store.setdefault("restore", None)
        self.time_ok = False

    # ---- header intake clears the time check: a new tip needs a new look

    def accept(self, headers):
        before = self.recs[-1]
        result = super().accept(headers)
        if self.recs[-1] is not before:
            self.time_ok = False
        if result == "reorg":
            self._drop_reorged_confirmations()
        return result

    # ---- the tip's age (rule A.2)

    def owner_time_check(self, utc_hour_start):
        """The owner states the UTC date and hour; utc_hour_start is that hour's start as a Unix time. None when the tip is plausible,
        else the reason for the refusal. A pass allows a restore (restore) until the tip changes."""
        S = utc_hour_start
        if S % 3600:
            return "the stated time is not the start of an hour"
        if self.tip_time < S - HEADROOM:
            return "tip too old, retry later"
        if self.tip_time >= S + 3600 + HEADROOM:
            return "your stated time is earlier than the chain; ask again"
        self.time_ok = True
        return None

    def clock_time_check(self, now):
        """The same for a device with a trusted clock."""
        if self.tip_time < now - HEADROOM:
            return "tip too old, retry later"
        if self.tip_time > now + HEADROOM:
            return "the clock is earlier than the chain"
        self.time_ok = True
        return None

    # ---- the dated form (rule A.3)

    def horizon(self, t):
        """T(t), the height at which day t starts."""
        return self.b0 + BLOCKS_PER_DAY * t

    def may_sign_day(self, addr, t):
        """None when day t's key at addr may sign now, else the reason. Reads hv, never the host's word for the date."""
        hv = self.hv
        if t < 0:
            return "no such day"
        if hv < self.horizon(t) + DAY_MARGIN:
            return "day %d has not begun on the validated chain (hv %d < %d)" % (t, hv, self.horizon(t) + DAY_MARGIN)
        if hv >= self.horizon(t + 1):
            return "day %d is over on the validated chain (hv %d >= %d)" % (t, hv, self.horizon(t + 1))
        days = self.store["days"].get(addr, {})
        if days and t <= max(int(d) for d in days):
            return "day %d is not above the last day recorded for this address (%d)" % (t, max(int(d) for d in days))
        r = self.store["restore"]
        if r is not None and "t0" in r and t < r["t0"] + 2:
            return "day %d is before t0 + 2 = %d of the restore" % (t, r["t0"] + 2)
        return None

    def sign_day(self, addr, t, msg_hash, signer=None):
        """Record day t at addr with the message's hash, then call signer(t) and return its result (True without one). The same
        message again at a recorded day returns the signer's bytes again; a different message at it, or any day the gate refuses,
        raises Refused with nothing recorded."""
        days = self.store["days"].get(addr, {})
        done = days.get(str(t))
        if done is not None:
            if done != msg_hash.hex():
                raise Refused("day %d at this address has signed a different message" % t)
            return True if signer is None else signer(t)
        why = self.may_sign_day(addr, t)
        if why is not None:
            raise Refused(why)
        self.store["days"].setdefault(addr, {})[str(t)] = msg_hash.hex()      # durable before any byte of the signature leaves
        return True if signer is None else signer(t)

    # ---- restore (rule A.4)

    def restore(self, v=None, rng=None, activity_height=None, epoch_active=None):
        """Restore from the seed. Needs a passed time check. activity_height: the highest block in which the host shows activity of
        the wallet's (the device refuses until it has validated up to it). epoch_active(H, v): whether the host shows activity on the
        epoch account of (H, v). v is the user's index 0..15 or, with none, drawn by rng (any object with randrange) and stored.
        Returns a dict: {"ok": True, "H", "v", "t0"}, or {"ok": False, "reason", "wait": bool}; wait is True when a later validated
        block would let the restore go through."""
        def refuse(reason, wait=False):
            return {"ok": False, "reason": reason, "wait": wait}
        if not self.time_ok:
            return refuse("no owner or clock check of the tip has passed")
        if v is not None and not 0 <= v < 16:
            return refuse("device index %r is not 0 to 15" % (v,))
        hv = self.hv
        if activity_height is not None and activity_height > hv:
            return refuse("the host shows activity at height %d above hv %d: sync the device first" % (activity_height, hv), True)
        if hv < self.b0:
            return refuse("hv %d is below B0 %d" % (hv, self.b0))
        prior = self.store["restore"]
        if prior is not None and not prior.get("abandoned") and prior.get("H") is not None:
            return refuse("a restore is active on epoch account of block %d; abandon it first" % prior["H"])
        tried = None if prior is None else prior.get("tried_H")
        if tried is not None and hv <= tried:
            return refuse("the account of block %d is not usable; wait for a later validated block" % tried, True)
        if v is None:
            if prior is not None and prior.get("v") is not None:
                v = prior["v"]
            else:
                v = rng.randrange(16)
        H = hv
        if epoch_active is not None and epoch_active(H, v):
            self.store["restore"] = dict(prior or {}, v=v, H=None, tried_H=H, abandoned=True)
            return refuse("the epoch account of (%d, %d) already shows activity; wait for a later validated block" % (H, v), True)
        self.store["restore"] = {"v": v, "H": H, "t0": (H - self.b0) // BLOCKS_PER_DAY, "tried_H": None, "abandoned": False,
                                 "sweeps": [], "coins": [], "confirmed": {}}      # a new record: the old account's sweeps no longer matter
        self.time_ok = False
        return {"ok": True, "H": H, "v": v, "t0": self.store["restore"]["t0"]}

    # ---- the epoch account (rule B)

    def _active(self):
        r = self.store["restore"]
        return r if r is not None and r.get("H") is not None and not r["abandoned"] else None

    def sign_founding_sweep(self, wtxid, locktime, coins, signer=None):
        """Record the wtxid of a founding sweep (or a replacement of it) and the coins it spends, then call signer(). The sweep pays
        index 0 of branch 0' of the epoch account and carries nLockTime = H; the host's transaction is checked for both elsewhere."""
        r = self._active()
        if r is None:
            raise Refused("no live epoch account")
        if locktime != r["H"]:
            raise Refused("nLockTime %d is not the restore block %d" % (locktime, r["H"]))
        if wtxid.hex() not in r["sweeps"]:
            r["sweeps"].append(wtxid.hex())
        for c in coins:
            if c not in r["coins"]:
                r["coins"].append(c)
        return True if signer is None else signer()

    def abandon(self):
        """Give the epoch account up: it signs nothing there and the next restore takes a later block."""
        r = self.store["restore"]
        if r is not None and r.get("H") is not None:
            r["tried_H"], r["abandoned"], r["H"] = r["H"], True, None      # t0 stays: the dated gate stays above it
        return None

    def see_tx(self, wtxid, inputs=(), pays_index0=False):
        """A transaction the host shows the device, in a block or not. inputs: for each input, (outpoint, prevout scriptPubKey, the
        derivation path the host says it has). An input is the wallet's if it spends a coin one of the device's sweeps spent, or if
        the device derives the scriptPubKey from its seed at that path. Own sweeps are the ones whose wtxid it recorded. Any other
        transaction that spends a coin of the wallet and (pays index 0 of the epoch account or spends a coin a sweep of the device
        spent) makes the device abandon the account; a payment to index 0 that spends nothing of the wallet's changes nothing, so a
        stranger cannot push the wallet off its account with dust. Returns True if it abandoned."""
        r = self.store["restore"]
        if r is None or r.get("H") is None or r["abandoned"]:
            return False
        if wtxid.hex() in r["sweeps"]:
            return False
        inputs = list(inputs)
        takes_sweep_coin = any(outpoint in r["coins"] for outpoint, _, _ in inputs)
        spends_wallet = takes_sweep_coin or (self.owns is not None and any(self.owns(spk, path) for _, spk, path in inputs))
        if spends_wallet and (pays_index0 or takes_sweep_coin):
            self.abandon()
            return True
        return False

    def confirm_sweep(self, proof):
        """Take the host's proof that one of the device's own sweeps is in a block of the device's chain, or raise Refused with the
        reason (nothing recorded). proof: {"block": the block hash as a header's prev field holds it, "coinbase": the coinbase
        serialized without witness data, "reserved": its witness reserved value, "coinbase_branch": its merkle branch to the header's
        merkle root (the coinbase is index 0), "wtxid", "wtxid_branch", "wtxid_index": the sweep's branch to the witness root}.
        The confirmation's height is the header's. A block that has left the kept headers is proved by "headers": the raw 80-byte
        headers [B, B + 1, .. B + k] from the sweep's block B up to a header the device keeps; "block" is still B's hash."""
        r = self.store["restore"]
        if r is None or r.get("H") is None or r["abandoned"]:
            raise Refused("no live epoch account")
        wtxid = proof["wtxid"]
        if wtxid.hex() not in r["sweeps"]:
            raise Refused("that wtxid is not one this device signed")
        height, merkle, block, done = self._locate(proof)
        cb, cb_branch, tx_branch = proof["coinbase"], proof["coinbase_branch"], proof["wtxid_branch"]
        if len(cb_branch) != len(tx_branch):
            raise Refused("the two merkle branches differ in length")
        root, rest = merkle_climb(sha256d(cb), cb_branch, 0)
        if root != merkle:
            raise Refused("the coinbase does not reach the header's merkle root")
        try:
            outputs = tx_outputs(cb)
        except ValueError as e:
            raise Refused("the coinbase: %s" % e)
        commits = [o for o in outputs if len(o) >= 38 and o[:6] == WITNESS_MAGIC]
        if not commits:
            raise Refused("the coinbase has no witness commitment")
        witness_root, rest = merkle_climb(wtxid, tx_branch, proof["wtxid_index"])
        if rest != 0:
            raise Refused("the wtxid's index is too big for its branch")
        if len(proof["reserved"]) != 32 or commits[-1][6:38] != sha256d(witness_root + proof["reserved"]):
            raise Refused("the wtxid does not reach the coinbase's witness commitment")
        r["confirmed"][wtxid.hex()] = {"height": height, "block": block.hex()}
        done()
        return None

    def _locate(self, proof):
        """(height, merkle root, hash of the block's header, done) for the block a sweep's proof names, or Refused. done() runs once
        the whole proof has passed."""
        if "headers" in proof:
            height, merkle, block = self._ancestor(proof["headers"], proof["block"])
        else:
            rec = next((x for x in self.recs if x.hash is not None and x.hash == proof["block"]), None)
            if rec is None or rec.merkle is None:
                raise Refused("that block is not a header this device keeps")
            height, merkle, block = rec.height, rec.merkle, rec.hash
        return height, merkle, block, lambda: None

    def _ancestor(self, headers, block):
        """(height, merkle root, hash) of the first of `headers`, a chain of raw headers that ends at a header the device keeps. No
        proof of work is checked on them: the kept header commits to every ancestor by hash, and the device validated its own chain
        when it took that header, so a run that links to it by hashes is that chain. The first header's height is the kept one's less
        the number of links."""
        if not headers:
            raise Refused("no headers")
        try:
            run = [parse_header(raw) for raw in headers]
        except HeaderError as e:
            raise Refused("headers: %s" % e)
        if run[0]["hash"] != block:
            raise Refused("the first header is not the block named")
        for n in range(1, len(run)):
            if run[n]["prev"] != run[n - 1]["hash"]:
                raise Refused("header %d does not link to the one before it" % n)
        end = next((x for x in self.recs if x.hash is not None and x.hash == run[-1]["hash"]), None)
        if end is None:
            raise Refused("the headers do not end at a header this device keeps")
        return end.height - (len(run) - 1), run[0]["merkle"], run[0]["hash"]

    def _drop_reorged_confirmations(self):
        """After a reorg: a confirmation whose block the chain no longer holds is gone. One older than the kept headers is below any
        fork a run may start at, so it stays."""
        r = self.store["restore"]
        if r is None:
            return
        held = {x.hash.hex() for x in self.recs if x.hash is not None}
        oldest = self.recs[0].height
        for w, c in list(r.get("confirmed", {}).items()):
            if c["height"] >= oldest and c["block"] not in held:
                del r["confirmed"][w]

    def may_sign_epoch_w(self):
        """None when a W key of the epoch account may sign, else the reason."""
        r = self.store["restore"]
        if r is None:
            return "no restore"
        if r["abandoned"] or r.get("H") is None:
            return "the epoch account was abandoned"
        if self.hv < r["H"] + FOUNDING_MARGIN:
            return "hv %d is below H + %d = %d" % (self.hv, FOUNDING_MARGIN, r["H"] + FOUNDING_MARGIN)
        if not any(self._deep_enough(c) for c in r["confirmed"].values()):
            return "the founding sweep this device signed has not confirmed %d deep" % CONFIRMATIONS
        return None

    def _deep_enough(self, c):
        """Whether a recorded confirmation is six deep on this device's chain."""
        return self.tip_height - c["height"] + 1 >= CONFIRMATIONS


class ProofDevice(Device):
    """A device that takes no stream of headers: it takes chain proofs (bip/qop-wallet.md section 4, rule 9), consecutive headers (at
    least MIN_CHAIN_HEADERS) with the first one's coinbase and its merkle branch, whose work adds up to CHAIN_WORK_BLOCKS blocks at the
    lowest target the device has accepted. The bound on a lie is its cost in work, not the difficulty of each header: a run of many
    easy headers with the same total work is as good as a run of few hard ones. Everything else, the day gate, restore, the epoch account and the abandon rule,
    is Device's. It keeps hv and the lowest target it has accepted (store["peak_target"], hex) durably, lowered only by a whole proof that
    passes; the tip it measures time by is the last header of the highest proof, held until it restarts.

    A chain proof is checked whole before anything is recorded. Nothing here reorganises: the device holds no chain, so a confirmation
    is never dropped. A proof's 144 headers on top of the sweep's block are the sweep's six confirmations."""

    def __init__(self, params, checkpoint, b0, store=None, owns=None):
        super().__init__(params, checkpoint, b0, store, owns)
        self.store.setdefault("peak_target", "%x" % decode_compact(checkpoint["bits"])[0])
        self._tip = (checkpoint["height"], checkpoint["times"][-1])

    @property
    def tip_height(self):
        return self._tip[0]

    @property
    def tip_time(self):
        return self._tip[1]

    @property
    def peak_target(self):
        return int(self.store["peak_target"], 16)

    def accept(self, headers):
        raise HeaderError("this device takes chain proofs, not a header stream")

    def verify_chain(self, headers, coinbase, branch):
        """Check a chain proof against the device's state; nothing changes. Returns what accept_chain records, or raises Refused."""
        if len(headers) < MIN_CHAIN_HEADERS:
            raise Refused("a chain proof has %d headers, fewer than %d" % (len(headers), MIN_CHAIN_HEADERS))
        for n, raw in enumerate(headers):
            if len(raw) != 80:
                raise Refused("header %d is %d bytes, not 80" % (n, len(raw)))
        run = [parse_header(raw) for raw in headers]
        root, _ = merkle_climb(sha256d(coinbase), branch, 0)
        if root != run[0]["merkle"]:
            raise Refused("the coinbase does not reach header 0's merkle root")
        try:
            height0 = bip34_height(coinbase_script_sig(coinbase))
        except ValueError as e:
            raise Refused("the coinbase's height: %s" % e)
        peak = self.peak_target
        lowest, work = peak, 0
        for n, hd in enumerate(run):
            height = height0 + n
            if n and hd["prev"] != run[n - 1]["hash"]:
                raise Refused("header %d does not link to the one before it" % n)
            target, negative, overflow = decode_compact(hd["bits"])
            if negative or overflow or target == 0 or target > self.params.pow_limit:
                raise Refused("header %d: nBits %08x is not a valid target" % (n, hd["bits"]))
            if n:
                prev_bits = run[n - 1]["bits"]
                if self.params.retarget and height % RETARGET_INTERVAL == 0:
                    old = decode_compact(prev_bits)[0]
                    low = decode_compact(encode_compact(old // RETARGET_FACTOR))[0]       # Core's own rounding of a quarter of it
                    if not low <= target <= old * RETARGET_FACTOR:
                        raise Refused("header %d: the retarget at %d moves the target by more than a factor of four" % (n, height))
                elif hd["bits"] != prev_bits:
                    raise Refused("header %d: nBits changes at %d, which is not a retarget height" % (n, height))
            if n >= MTP_SPAN:
                med = sorted(x["time"] for x in run[n - MTP_SPAN:n])[MTP_SPAN // 2]
                if hd["time"] <= med:
                    raise Refused("header %d: timestamp %d is not above the median time past %d" % (n, hd["time"], med))
            if int.from_bytes(hd["hash"], "little") > target:
                raise Refused("header %d: proof of work fails" % n)
            lowest = min(lowest, target)
            work += work_of(target)
        if work < CHAIN_WORK_BLOCKS * work_of(peak):
            raise Refused("the headers' work is less than that of %d blocks at the lowest target this device has accepted" % CHAIN_WORK_BLOCKS)
        return {"height0": height0, "merkle0": run[0]["merkle"], "hash0": run[0]["hash"], "last_height": height0 + len(run) - 1,
                "last_time": run[-1]["time"], "lowest": lowest}

    def _apply_chain(self, info):
        self.store["hv"] = max(self.store["hv"], info["last_height"])
        self.store["peak_target"] = "%x" % min(self.peak_target, info["lowest"])
        if info["last_height"] > self.tip_height:
            self._tip = (info["last_height"], info["last_time"])
            self.time_ok = False                     # a new tip needs a new look

    def accept_chain(self, headers, coinbase, branch):
        """Take a chain proof: hv rises to its last header's height, the lowest target accepted falls to its lowest, and its last header
        is the tip the time checks use (if it is above the tip the device has). Returns the last height, or raises Refused."""
        info = self.verify_chain(headers, coinbase, branch)
        self._apply_chain(info)
        return info["last_height"]

    def _locate(self, proof):
        """A sweep's proof here is a chain proof whose first header is the sweep's block, with the same coinbase for the BIP 141
        commitment: proof["headers"], proof["coinbase"], proof["coinbase_branch"] as for accept_chain."""
        info = self.verify_chain(proof["headers"], proof["coinbase"], proof["coinbase_branch"])
        return info["height0"], info["merkle0"], info["hash0"], lambda: self._apply_chain(info)

    def _deep_enough(self, c):
        return c["height"] <= self.hv
