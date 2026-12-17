#!/usr/bin/env python3
"""Exhaustive check of QOP's restore, epoch-account and dated-key rules (bip/qop.md section 8, bip/qop-wallet.md sections 1, 4 and 6,
analysis/proofs.md section 8).

Time runs in blocks, BPD = 3 to a day. The true height x grows one block at a time. Up to three incarnations of one seed live one
after another (a device is lost, then the seed is restored). Each incarnation has its own validated height hv, at most x and at most
`stale` blocks behind it when it is made; an attacker who controls the chain source may show any such lag, and may move a view
forward by any amount within the bound at each block (more lag after a restore only delays signing, so the bound costs nothing). Each incarnation signs:
  - ordinary W positions on the account it owns: the wallet's first account ('main'), or the epoch account ('e', H, v) of the block
    H it restored at (H = its hv then) and its device index v;
  - day keys of the dated form, on any address it knows, at the day its hv is in.
Every signature names a key; the property checked is that no key signs twice. (Re-sending an identical message is never a second
message, and is not modelled.) An incarnation's own record stops it repeating a position or a day at one address.

The rules, each switchable so that the model can show what it is for:
  restore       H = hv. It refuses unless hv reaches the latest block with any activity of the wallet's it can see (`activity`), and waits
                for a later block while the epoch account of (hv, v) shows activity. `hide`: the source shows nothing at the restore.
  founding      the first sweep to the epoch account pays its index 0 with nLockTime = H, so it confirms at a height above H. W on the
                account waits for hv >= H + BPD + 1 (`margin`) and for the device's own sweep, byte for byte, to be the one that
                confirmed: founding = 'bytes'. 'any' is the earlier rule: any confirmed activity on the account will do. 'none': no rule.
  rule 3        no other transaction the device sees that spends a coin of the wallet pays index 0 of the account (`rule3`; a stranger's
                payment there changes nothing, and the model has none); a device whose source hides it does not see it.
  dated         day t signs only with hv in [BPD t + 1, BPD t + BPD) (day_rule 'device'; the + 1 stands in for the six blocks of
                bip/qop.md), and at t >= t0 + 2 after a restore, t0 = H // BPD. day_rule 'host' is the earlier rule: any day the host names.

Sweeps of two incarnations to one epoch account relate by `rel`: 'disjoint' (different coins, so both can confirm: the best for an
attacker, and what a source that hides a first restore's sweep from a second gives), 'differ' (the same coins, different bytes or fee,
so at most one confirms), 'identical' (the same bytes, so one transaction confirms for both).

A transaction that never confirms leaves no trace a restore can see; one that confirms shows its account and its block to any
later restore that is not hidden from. Only confirmed transactions are seen (a device would also see some in the mempool, which
only makes it abandon sooner).

Breadth-first search over every interleaving, `max_act` signing/restoring/losing actions deep; block steps cost nothing. States are
tuples of small integers and strings, kept once in `dist`; a counterexample is rebuilt from parent links. Run it under
`systemd-run --user --scope -q -p MemoryMax=8G`. Exit status 1 if any case has an unexpected outcome."""
import sys
import time

BPD = 3             # blocks per day
DM = 1              # a day's key signs from its first block + DM (bip/qop.md: + 6 of 144)
MARGIN = BPD + 1    # W on an epoch account waits for hv >= H + MARGIN (bip/qop-wallet.md: H + 145)
POSITIONS = 3       # ordinary positions per address (default tree: 3, the 4th is the certificate)
MAX_INC = 3         # incarnations of the seed, the first plus two restores
KEYS_ALL = ('ord', 'day')


def check(stale_max=0, hide=False, keys=KEYS_ALL, pair=None, rel='disjoint', pair_blocks='same', margin=True, activity=True,
          founding='bytes', rule3=True, day_rule='device', hmax=12, max_act=9):
    """Returns (counterexample or None, number of states). pair: None for one restore at a time (device index 0), else the device
    indices (vA, vB) of two restores made at once from one view of the chain, each blind to the other's transactions until they
    confirm; pair_blocks 'same' gives both the same restore block, 'next' gives B the block after A's."""
    marg = MARGIN if margin else 0
    days = hmax // BPD + 1
    # Everything is a small integer so that a state costs a few hundred bytes. An account is 0 ('main') or 1 + 2H + v ('e', H, v).
    #  state: (x, incs, used, smax, saccts, conf)
    #  inc:   (live, acct, H, hv, ctr, sd, swept, sid): live 1 or 0 (lost); sd: bit set of (address, day) it has signed; sid: which
    #         sweep it made (shared when the bytes are identical)
    #  used:  bit set of the keys signed by any incarnation (an ordinary key of 'main' is only ever signed by the first, which counts
    #         its own positions, so it is left out); smax / saccts: the latest block and the accounts (bit set) with confirmed
    #         activity, which is all a restore can see; conf: bit set of (account, sid) of confirmed founding sweeps
    na = 2 * hmax + 3
    day_base = na * POSITIONS

    def acct_name(a):
        return 'main' if a == 0 else '(H=%d,v=%d)' % ((a - 1) // 2, (a - 1) % 2)

    def fmt(ev):
        k = ev[0]
        if k == 'block':
            return 'block %d, views %s' % (ev[1], list(ev[2]))
        if k == 'lost':
            return 'inc%d lost' % ev[1]
        if k == 'restore':
            return 'restore: views %s, accounts %s' % (list(ev[1]), [acct_name(a) for a in ev[2]])
        if k == 'sweep':
            return 'inc%d founding sweep to %s (%s)' % (ev[1], acct_name(ev[2]), 'confirms' if ev[3] else 'never confirms')
        if k == 'ord':
            return 'inc%d signs ordinary %s pos %d (%s)' % (ev[1], acct_name(ev[2]), ev[3], 'confirms' if ev[4] else 'never confirms')
        if k == 'day':
            return 'inc%d signs day key %s day %d (%s)' % (ev[1], acct_name(ev[2]), ev[3], 'confirms' if ev[4] else 'never confirms')
        if k == 'twice':
            return 'inc%d signs %s a second time' % (ev[1], ev[2])
        return str(ev)

    intern = {}

    def inc_of(*fields):
        return intern.setdefault(fields, fields)
    start = (0, (inc_of(1, 0, -1, 0, 0, 0, 0, 0),), 0, -1, 0, 0)
    seen = {start: None}                 # state -> the state it was first reached from

    def sid_of(i):
        return 0 if rel == 'identical' else i

    def block_succ(state):
        x, incs, used, smax, saccts, conf = state
        if x >= hmax:
            return
        x1 = x + 1
        live = [i for i, v in enumerate(incs) if v[0]]
        views = [()]
        for i in live:
            views = [vs + (h,) for vs in views for h in range(max(incs[i][3], x1 - stale_max), x1 + 1)]
        for vs in views:
            nincs = list(incs)
            for i, h in zip(live, vs):
                nincs[i] = inc_of(*(incs[i][:3] + (h,) + incs[i][4:]))
            yield (x1, tuple(nincs), used, smax, saccts, conf), ('block', x1, vs)

    def action_succ(state):
        """Yields (next state or None, event, violation?)."""
        x, incs, used, smax, saccts, conf = state
        live = [i for i, v in enumerate(incs) if v[0]]

        def conf_eff(c, a):
            return (max(smax, x), saccts | 1 << a) if c else (smax, saccts)
        for i in live:
            _, a, H, hv, ctr, sd, swept, sid = incs[i]

            def with_inc(**kw):
                f = dict(ctr=ctr, sd=sd, swept=swept)
                f.update(kw)
                nincs = list(incs)
                nincs[i] = inc_of(1, a, H, hv, f['ctr'], f['sd'], f['swept'], sid)
                return tuple(nincs)
            # the founding sweep to the epoch account: nLockTime = H, so it confirms in a block above H
            if a and not swept and x >= H + 1:
                for c in (True, False):
                    nconf, nsmax, nsacc = conf, smax, saccts
                    if c:
                        if rel == 'differ' and any(conf >> (a * 3 + o) & 1 for o in range(3) if o != sid):
                            continue            # the same coins are spent already
                        nconf = conf | 1 << (a * 3 + sid)
                        nsmax, nsacc = conf_eff(True, a)
                    yield ((x, with_inc(swept=1), used, nsmax, nsacc, nconf), ('sweep', i, a, c), False)
            # ordinary W positions
            if 'ord' in keys and ctr < POSITIONS:
                if a == 0:
                    ok = True
                else:
                    if founding == 'none':
                        founded = True
                    elif founding == 'any':
                        founded = bool(saccts >> a & 1)
                    else:
                        others = any(conf >> (a * 3 + o) & 1 for o in range(3) if o != sid)
                        founded = swept and bool(conf >> (a * 3 + sid) & 1) and (hide or not rule3 or not others)
                    ok = hv >= H + marg and founded
                if ok:
                    bit = 0 if a == 0 else 1 << (a * POSITIONS + ctr)
                    for c in (True, False):
                        if used & bit:
                            yield (None, ('twice', i, ('ordinary', acct_name(a), ctr)), True)
                            return
                        nsmax, nsacc = conf_eff(c, a)
                        yield ((x, with_inc(ctr=ctr + 1), used | bit, nsmax, nsacc, conf), ('ord', i, a, ctr, c), False)
            # day keys, on any address it knows
            if 'day' in keys:
                if day_rule == 'device':
                    cands = [hv // BPD] if hv % BPD >= DM else []
                else:
                    cands = range(0, days)
                known = {a} | {v[1] for v in incs[:i]}
                for b in sorted(known):
                    for t in cands:
                        if H is not None and H >= 0 and t < H // BPD + (2 if margin else 0):
                            continue
                        if any(sd >> (b * days + u) & 1 for u in range(t, days)):
                            continue            # not above the last day recorded at this address
                        bit = 1 << (day_base + b * days + t)
                        for c in (True, False):
                            if used & bit:
                                yield (None, ('twice', i, ('day key', acct_name(b), t)), True)
                                return
                            nsmax, nsacc = conf_eff(c, b)
                            yield ((x, with_inc(sd=sd | 1 << (b * days + t)), used | bit, nsmax, nsacc, conf),
                                   ('day', i, b, t, c), False)
            lost = list(incs)
            lost[i] = inc_of(0, a, None, 0, 0, 0, 0, 0)
            yield ((x, tuple(lost), used, smax, saccts, conf), ('lost', i), False)
        if not live and len(incs) < MAX_INC:
            vmax, vaccts = (-1, 0) if hide else (smax, saccts)

            def acct_of(hh, v):
                return 1 + 2 * hh + v

            def can(hh, v):
                return not (activity and (hh < vmax or vaccts >> acct_of(hh, v) & 1))
            for s in range(stale_max + 1):
                hv = x - s
                if hv < 0:
                    continue
                if pair is None:
                    if can(hv, 0):
                        ac = acct_of(hv, 0)
                        new = inc_of(1, ac, hv, hv, 0, 0, 0, sid_of(len(incs)))
                        yield ((x, incs + (new,), used, smax, saccts, conf), ('restore', (hv,), (ac,)), False)
                else:
                    hb = hv if pair_blocks == 'same' else hv + 1
                    if hb > x or not (can(hv, pair[0]) and can(hb, pair[1])):
                        continue
                    xa, xb = acct_of(hv, pair[0]), acct_of(hb, pair[1])
                    new = (inc_of(1, xa, hv, hv, 0, 0, 0, sid_of(len(incs))), inc_of(1, xb, hb, hb, 0, 0, 0, sid_of(len(incs) + 1)))
                    yield ((x, incs + new, used, smax, saccts, conf), ('restore', (hv, hb), (xa, xb)), False)

    def trace_of(st, last):
        chain = [st]
        while seen[chain[-1]] is not None:
            chain.append(seen[chain[-1]])
        chain.reverse()
        out = []
        for p, q in zip(chain, chain[1:]):
            ev = None
            for n, e in block_succ(p):
                if n == q:
                    ev = e
                    break
            else:
                for n, e, _ in action_succ(p):
                    if n == q:
                        ev = e
                        break
            out.append(fmt(ev))
        return out + [fmt(last)]

    frontier = [start]
    for level in range(max_act + 1):
        closure = list(frontier)
        stack = list(frontier)
        while stack:
            st = stack.pop()
            for ns, ev in block_succ(st):
                if ns not in seen:
                    seen[ns] = st
                    stack.append(ns)
                    closure.append(ns)
        if level == max_act:
            break
        nxt = []
        for st in closure:
            for ns, ev, bad in action_succ(st):
                if bad:
                    return trace_of(st, ev), len(seen)
                if ns not in seen:
                    seen[ns] = st
                    nxt.append(ns)
        frontier = nxt
    return None, len(seen)


def cases():
    S1, S2 = BPD, 2 * BPD        # a tip up to a day behind, and one two days behind
    P = dict(keys=('ord',), stale_max=0, hide=False)
    return [
        # 1. the eleven cases of the earlier model, recast; the same-index pair is replaced by 3-5 below
        ("1a honest sources, right clock", dict(stale_max=0, hide=False), False),
        ("1b tip up to 1 day stale", dict(stale_max=S1, hide=False), False),
        ("1c ordinary keys: tip 2+ days stale, activity visible", dict(stale_max=S2, hide=False, keys=('ord',)), False),
        ("1d ordinary keys: tip 2+ days stale, activity hidden (stated residual)", dict(stale_max=S2, hide=True, keys=('ord',)), True),
        ("1e day keys: tip 2+ days stale, unconfirmed dated spend (stated residual, Claim 11b bounds it)",
         dict(stale_max=S2, hide=False, keys=('day',), hmax=9), True),
        ("1f without the H + BPD + 1 and t0 + 2 margins, honest sources", dict(stale_max=0, hide=False, margin=False, hmax=6), True),
        ("1g ordinary keys without the latest-activity rules and rule 3, 2+ days stale",
         dict(stale_max=S2, hide=False, keys=('ord',), activity=False, rule3=False), True),
        ("1h ordinary keys without the founding-sweep rule, tip up to 1 day stale",
         dict(stale_max=S1, hide=False, keys=('ord',), founding='none'), False),
        ("1i ordinary keys without the founding-sweep rule, 2+ days stale",
         dict(stale_max=S2, hide=False, keys=('ord',), founding='none'), True),
        ("1j two restores at once, different indices (ordinary keys)", dict(P, pair=(0, 1), rel='disjoint'), False),
        # the same attack on the same pair of restores, shown to depend on each rule
        ("1k ordinary keys without the latest-activity rules, with rule 3, 2+ days stale (rule 3 alone)",
         dict(stale_max=S2, hide=False, keys=('ord',), activity=False), False),
        ("1l ordinary keys, activity hidden, tip up to 1 day stale", dict(stale_max=S1, hide=True, keys=('ord',)), False),
        ("1m the same without the H + BPD + 1 margin", dict(stale_max=S1, hide=True, keys=('ord',), margin=False), True),
        # 2-5. two restores at once with one index
        ("2  two restores at once, same index, different blocks", dict(P, pair=(0, 0), pair_blocks='next', rel='disjoint', stale_max=1), False),
        ("3  two restores at once, same index, same block, founding sweeps differ", dict(P, pair=(0, 0), rel='differ'), False),
        ("4  same index, same block, byte-identical founding sweeps (the remaining residual)", dict(P, pair=(0, 0), rel='identical'), True),
        ("5  case 3 without the founding-sweep byte match (any confirmed sweep will do)",
         dict(P, pair=(0, 0), rel='differ', founding='any'), True),
        ("5b case 3 without rule 3 (the byte match alone)", dict(P, pair=(0, 0), rel='differ', rule3=False), False),
        ("5c same index, same block, sweeps spend different coins, sources honest", dict(P, pair=(0, 0), rel='disjoint'), False),
        ("5d the same without rule 3", dict(P, pair=(0, 0), rel='disjoint', rule3=False), True),
        ("5e the same with the sweep of one hidden from the other (stated residual)", dict(P, pair=(0, 0), rel='disjoint', hide=True), True),
        # 6-7. the host names a future day for the dated form
        ("6  day keys: the host names the day and the device trusts it (earlier rule)",
         dict(stale_max=S1, hide=False, keys=('day',), day_rule='host'), True),
        ("7  day keys: the device decides the day from its own headers", dict(stale_max=S1, hide=False, keys=('day',)), False),
        # 8. margin 0, honest
        ("8  without the H + BPD + 1 margin, honest sources", dict(stale_max=0, hide=False, margin=False, hmax=6), True),
    ]


def main():
    cs = cases()
    bad = 0
    rows = []
    for name, kw, expect_break in cs:
        t0 = time.time()
        ce, n = check(**kw)
        dt = time.time() - t0
        found = ce is not None
        ok = found == expect_break
        bad += not ok
        rows.append((name, n, dt))
        print("%s  %-96s %s" % ("PASS" if ok else "FAIL", name, "breaks (expected)" if found and expect_break
                                 else "breaks" if found else "holds"))
        print("        %d states, %.1f s" % (n, dt))
        if found:
            for e in ce:
                print("        " + e)
        sys.stdout.flush()
    print("TOTAL %d/%d as expected; %d states, %.1f s" % (len(cs) - bad, len(cs), sum(r[1] for r in rows), sum(r[2] for r in rows)))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
