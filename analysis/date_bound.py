#!/usr/bin/env python3
"""How stale a tip that passes the device's time check can be, and how unlikely that much staleness is (bip/qop.md section 8).

A device takes a tip when the owner's stated time passes owner_time_check, or its clock passes clock_time_check (reference/python/
qop_device.py). With S the start of the hour the owner stated, the true time `now` is in [S, S + 1 h), and the tip's timestamp is at
least S - 2 h, so at least now - 3 h. A node refuses a header whose timestamp is more than 2 h ahead of its own clock, so a header
stamped tau was accepted by nodes no earlier than tau - 2 h: the tip was the network's best at most 3 h + 2 h = 5 h before now.
(With a trusted clock the tip's stamp is at least now - 2 h, and the figure is 4 h.)

For the restore to take a day that is more than one day early, 144 or more blocks would have to follow the tip within those hours.
Blocks arrive as a Poisson process of 6 an hour at today's hashrate, and m times that if the hashrate were m times what the
difficulty expects. This prints P(N >= 144) for N ~ Poisson(6 * hours * m), summed exactly in log space, and the chance that an honest
tip fails the 2 h check (no block for 2 h: e^-12). No dependencies."""
import math


def log_pmf(k, lam):
    return -lam + k * math.log(lam) - math.lgamma(k + 1)


def tail(lam, k0=144, extra=4000):
    """P(N >= k0) for N ~ Poisson(lam), as log10, by log-sum-exp over k0 .. k0 + extra."""
    logs = [log_pmf(k, lam) for k in range(k0, k0 + extra)]
    top = max(logs)
    return (top + math.log(sum(math.exp(x - top) for x in logs))) / math.log(10)


def main():
    print("P(N >= 144), N ~ Poisson(6 * hours * m): blocks in the hours the tip may be behind, at m times the expected hashrate")
    print("%8s" % "hours" + "".join("%12s" % ("x%g" % m) for m in (1, 1.5, 2, 3, 4)))
    for hours in (4, 5):
        row = ["%8d" % hours]
        for m in (1, 1.5, 2, 3, 4):
            row.append("%12s" % ("%.1e" % 10 ** tail(6 * hours * m)))
        print("".join(row))
    print("a tip with a trusted clock is at most 4 h old, one checked against the owner's stated hour at most 5 h")
    print("honest tip refused by the 2 h check (no block for 2 h at 6 an hour): e^-12 = %.2e" % math.exp(-12))
    # checks of the arithmetic
    assert abs(sum(math.exp(log_pmf(k, 30.0)) for k in range(0, 400)) - 1) < 1e-12
    assert abs(10 ** tail(30.0, k0=0) - 1) < 1e-12


if __name__ == "__main__":
    main()
