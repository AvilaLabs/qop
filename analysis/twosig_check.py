# Independent recount of the two-signature forgery cost (twosig.py uses a DP over digit sums).
# Method 1: exact inclusion-exclusion over the 2^16 subsets of chains that overflow their upper bound 255.
# Method 2: end to end with the real digit function (core-tests/qop_util.py): sign two messages with one W key,
#   then grind (m, ctr) until a digit vector clears every revealed chain and sums to 2040; compare the number
#   of trials with 1/P from method 1. Only pairs whose predicted cost is small enough to grind in Python are used.
import math, os, random, sys, hashlib
from math import comb
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "core-tests"))
sys.path.insert(0, os.environ.get("CORE_FUNCTIONAL", os.path.join(os.path.expanduser("~"), "bitcoin", "test", "functional")))
NL, NS = 16, 2040

def count_ie(c, total=NS):
    # d_i = c_i + e_i, 0 <= e_i <= u_i = 255 - c_i, sum e = R
    R = total - sum(c)
    if R < 0: return 0
    u1 = [256 - ci for ci in c]          # u_i + 1
    # sum over subsets J of (-1)^|J| C(R - sum_{J}(u_i+1) + 15, 15); group subsets by their shift with a DP
    shifts = {0: 1}
    for w in u1:
        nxt = dict(shifts)
        for s, k in shifts.items():
            nxt[s + w] = nxt.get(s + w, 0) - k
        shifts = nxt
    tot = 0
    for s, k in shifts.items():
        r = R - s
        if r >= 0: tot += k * comb(r + NL - 1, NL - 1)
    return tot

def count_dp(c, total=NS):
    dp = {0: 1}
    for ci in c:
        nd = {}
        for s, w in dp.items():
            for x in range(ci, 256):
                t = s + x
                if t > total: break
                nd[t] = nd.get(t, 0) + w
        dp = nd
    return dp.get(total, 0)

def sample(rng):
    while True:
        v = [rng.randrange(256) for _ in range(NL)]
        if sum(v) == NS: return v

rng = random.Random(7)
# method 1 against the DP on 40 random pairs, and the distribution over 2,000 pairs
for _ in range(40):
    a, b = sample(rng), sample(rng)
    c = [min(x, y) for x, y in zip(a, b)]
    assert count_ie(c) == count_dp(c), c
logs = []
for _ in range(2000):
    a, b = sample(rng), sample(rng)
    c = [min(x, y) for x, y in zip(a, b)]
    logs.append(-math.log2(count_ie(c) / 256 ** NL))
logs.sort()
q = lambda f: logs[int(f * (len(logs) - 1))]
print("method 1 (inclusion-exclusion, matches the DP on 40 pairs): 2000 pairs, work log2 min %.1f p10 %.1f median %.1f p90 %.1f max %.1f"
      % (logs[0], q(.1), q(.5), q(.9), logs[-1]))

# method 2: real hashes
from qop_util import WKey, digits
limit = float(os.environ.get("TWOSIG_MAXLOG2", "17"))
pairs_done, ratios = 0, []
key_i = int(os.environ.get("TWOSIG_START", "0"))
while pairs_done < int(os.environ.get("TWOSIG_PAIRS", "12")):
    key_i += 1
    k = WKey(b"twosig check %d" % key_i, ps=hashlib.sha256(b"ps%d" % key_i).digest()[:16])
    sigs = []
    for t in range(2):
        m = hashlib.sha256(b"msg %d %d" % (key_i, t)).digest()
        cc = 0
        while sum(digits(k.ps, k.rho, m, cc)) != NS: cc += 1
        sigs.append(list(digits(k.ps, k.rho, m, cc)))
    c = [min(x, y) for x, y in zip(*sigs)]
    lp = -math.log2(count_ie(c) / 256 ** NL)
    if lp > limit: continue
    trials = 0
    while True:
        m = os.urandom(32)
        for cc in range(65536):
            trials += 1
            d = digits(k.ps, k.rho, m, cc)
            if sum(d) == NS and all(x >= y for x, y in zip(d, c)):
                break
        else:
            continue
        break
    pairs_done += 1
    ratios.append(trials / 2 ** lp)
    print(f"pair {pairs_done}: predicted 2^{lp:.2f} = {2**lp:.0f} trials, found a forgeable digit vector after {trials}")
gm = math.exp(sum(math.log(r) for r in ratios) / len(ratios))
am = sum(ratios) / len(ratios)
print(f"method 2: {len(ratios)} pairs, mean of trials/predicted {am:.2f} (geometric {gm:.2f}; a correct model gives a mean near 1, geometric near 0.56)")
