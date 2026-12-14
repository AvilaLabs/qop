#!/usr/bin/env python3
"""Exhaustive check of QOP's restore and dated-key rules (bip/qop.md section 8, analysis/proofs.md section 8).

The model is small and explicit. Time moves in whole days. Up to three incarnations of one seed live one after
another (a device is lost, then the seed is restored). Each incarnation signs:
  - ordinary W positions on the account it owns (the wallet's first account, or the epoch account of its t0);
  - day keys of the dated form, on any address it knows, at the day it believes it is.
Every signature names a key and a message; the property checked is that no key is ever used for two different
messages. Re-sending an identical message is modelled too (it never counts as a second message).

An attacker may, at a restore, show a tip that is `stale` days old (the restore's clock must be wrong by at least
as much, or the device takes its host's word), and may hide the wallet's earlier activity from the restore.
Breadth-first search over every interleaving up to the bounds below. Run: python3 analysis/restore_model.py

The device index v (qop-wallet.md section 1) is part of the epoch account, ('epoch', t0, v). Most cases restore one device at a
time with v = 0. The two-restores-at-once cases restore two devices on the same day, from one view of the chain, each blind to
the other's transactions: with different indices their accounts differ, with the same index they share one. A restore of this
kind counts its sweep as founded only once its own sweep confirms, since it cannot see the other's.

Memory: states are tuples of small integers and strings, kept once in `seen`; a counterexample is rebuilt from parent links
instead of a trace list per queued state. Run it under `systemd-run --user --scope -q -p MemoryMax=8G`.
"""
import itertools
import sys
from collections import deque

DAYS = 6            # the true day runs 0..DAYS-1
POSITIONS = 3       # ordinary positions per address (default tree: 3, the 4th is the certificate)
MAX_INC = 3         # incarnations of the seed, the first plus two restores
MAX_DEPTH = 13      # events per run


def check(stale_max, hide, rule_latest_activity=True, rule_margin=2, rule_skip_used_epoch=True, rule_founding=True,
          keys=('ord', 'day'), pair=None):
    """Returns a counterexample (list of events) or None. The rule_* switches let the model show what each rule is for.
    pair: None for one restore at a time (device index 0); else the two device indices (v1, v2) of two restores made at once."""
    # state: (day, incs, released, seen_max, seen_accts, msgs)
    #  incs: tuple of (alive, account, t0, lag, ord_counter, last_day, swept, own_confirmed); account 'main' or ('epoch', t0, v)
    #  released: frozenset of (key, msg); key = ('ord', account, pos) | ('day', account, t)
    #  seen_max / seen_accts: the latest day and the set of accounts with confirmed activity, which is all a restore
    #  can use; a transaction that never confirms leaves no trace a restore can see.
    start = (0, (('L', 'main', None, 0, 0, -1, False, False),), frozenset(), -1, frozenset(), 0)
    seen = {start: None}                 # state -> (parent state, event)
    q = deque([(start, 0)])

    def trace_of(st):
        out = []
        while seen[st] is not None:
            st, ev = seen[st]
            out.append(ev)
        return out[::-1]
    while q:
        state, depth = q.popleft()
        day, incs, rel, smax, saccts, msgs = state
        used = {}
        for k, m in rel:
            if k in used and used[k] != m:
                return trace_of(state)
            used[k] = m
        if depth >= MAX_DEPTH:
            continue
        nexts = []
        if day + 1 < DAYS:
            nexts.append(((day + 1, incs, rel, smax, saccts, msgs), 'day %d' % (day + 1)))

        def act(conf, a):
            return (max(smax, day), saccts | {a}) if conf else (smax, saccts)
        live = [i for i, x in enumerate(incs) if x[0] == 'L']
        for i in live:
            alive, acct, t0, lag, ctr, last, swept, fconf = incs[i]
            believed = day - lag
            if acct != 'main' and not swept:
                for c in (True, False):
                    inc2 = list(incs); inc2[i] = (alive, acct, t0, lag, ctr, last, True, c)
                    nexts.append(((day, tuple(inc2), rel) + act(c, acct) + (msgs,),
                                  'inc%d sweeps old coins through E to %s (%s)' % (i, acct, 'confirms' if c else 'never confirms')))
            founded = acct == 'main' or not rule_founding or (fconf if pair else acct in saccts)
            epoch_ok = acct == 'main' or (believed >= t0 + rule_margin and founded)
            if 'ord' in keys and ctr < POSITIONS and epoch_ok:
                k = ('ord', acct, ctr)
                inc2 = list(incs); inc2[i] = (alive, acct, t0, lag, ctr + 1, last, swept, fconf)
                for c in (True, False):
                    nexts.append(((day, tuple(inc2), rel | {(k, msgs)}) + act(c, acct) + (msgs + 1,),
                                  'inc%d signs ordinary %s pos %d (%s)' % (i, acct, ctr, 'confirms' if c else 'never confirms')))
            known = {acct} | {x[1] for x in incs[:i]}
            if 'day' in keys and believed > last and (t0 is None or believed >= t0 + rule_margin):
                for a in sorted(known, key=str):
                    k = ('day', a, believed)
                    inc2 = list(incs); inc2[i] = (alive, acct, t0, lag, ctr, believed, swept, fconf)
                    for c in (True, False):
                        nexts.append(((day, tuple(inc2), rel | {(k, msgs)}) + act(c, a) + (msgs + 1,),
                                      'inc%d signs day key %s day %d (%s)' % (i, a, believed, 'confirms' if c else 'never confirms')))
            inc2 = list(incs); inc2[i] = ('X',) + incs[i][1:]
            nexts.append(((day, tuple(inc2), rel, smax, saccts, msgs), 'inc%d lost' % i))
        if not live and len(incs) < MAX_INC:
            for stale in range(0, stale_max + 1):
                if stale > day:
                    continue
                vmax, vaccts = (-1, frozenset()) if hide else (smax, saccts)

                def restored(v):
                    """The restore's t0 and epoch account for device index v, from the view (vmax, vaccts)."""
                    t0 = day - stale
                    if rule_latest_activity:
                        t0 = max(t0, vmax)
                    if rule_skip_used_epoch:
                        while ('epoch', t0, v) in vaccts:
                            t0 += 1
                    return t0, ('epoch', t0, v)
                if pair is None:
                    t0, acct = restored(0)
                    nexts.append(((day, incs + (('L', acct, t0, stale, 0, -1, False, False),), rel, smax, saccts, msgs),
                                  'restore: tip %d days stale, t0=%d%s' % (stale, t0, ', activity hidden' if hide else '')))
                else:
                    new = []
                    for v in pair:
                        t0, acct = restored(v)
                        new.append(('L', acct, t0, stale, 0, -1, False, False))
                    nexts.append(((day, incs + tuple(new), rel, smax, saccts, msgs),
                                  'two restores at once, device indices %d and %d, t0=%d and %d' % (pair + (new[0][2], new[1][2]))))
        for st, ev in nexts:
            if st not in seen:
                seen[st] = (state, ev)
                q.append((st, depth + 1))
    return None


def main():
    cases = [
        ("honest sources, right clock", dict(stale_max=0, hide=False), False),
        ("tip up to 1 day stale", dict(stale_max=1, hide=False), False),
        ("ordinary keys: tip 2+ days stale, activity visible", dict(stale_max=3, hide=False, keys=('ord',)), False),
        ("ordinary keys: tip 2+ days stale, activity hidden (stated residual)",
         dict(stale_max=3, hide=True, keys=('ord',)), True),
        ("day keys: tip 2+ days stale, unconfirmed dated spend (stated residual, Claim 11b bounds it)",
         dict(stale_max=3, hide=False, keys=('day',)), True),
        ("without the t0+2 margin, honest sources", dict(stale_max=0, hide=False, rule_margin=0), True),
        ("ordinary keys without the latest-activity rules, 2+ days stale",
         dict(stale_max=3, hide=False, keys=('ord',), rule_latest_activity=False, rule_skip_used_epoch=False), True),
        ("without the founding-sweep rule, tip up to 1 day stale", dict(stale_max=1, hide=False, rule_founding=False), False),
        ("ordinary keys without the founding-sweep rule, 2+ days stale",
         dict(stale_max=3, hide=False, keys=('ord',), rule_founding=False), True),
        # two devices restored on the same day, each blind to the other (qop-wallet.md section 1, "Device index")
        ("two restores at once, different indices (ordinary keys)", dict(stale_max=0, hide=False, keys=('ord',), pair=(0, 1)), False),
        ("two restores at once, same index, neither sees the other (ordinary keys)",
         dict(stale_max=0, hide=False, keys=('ord',), pair=(0, 0)), True),
    ]
    bad = 0
    for name, kw, expect_break in cases:
        ce = check(**kw)
        found = ce is not None
        ok = found == expect_break
        bad += not ok
        print("%s  %-92s %s" % ("PASS" if ok else "FAIL", name, "breaks (expected)" if found and expect_break
                                 else "breaks" if found else "holds"))
        if found:
            for e in ce:
                print("        " + e)
        sys.stdout.flush()
    print("TOTAL %d/%d as expected" % (len(cases) - bad, len(cases)))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
