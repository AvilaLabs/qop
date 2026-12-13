# Cost of a W forgery after two signatures on different messages.
# Forger needs a digit vector d (16 bytes from a random-oracle query) with sum 2040 and d_i >= min(a_i, b_i),
# where a, b are the two signed vectors (each uniform among vectors with sum 2040).
import random, math
def sample_sum2040(rng):
    while True:
        v=[rng.randrange(256) for _ in range(16)]
        if sum(v)==2040: return v
def count_ge(c, total=2040):
    # number of d in prod [c_i,255] with sum == total, via DP over shifted ranges
    dp={0:1}
    for ci in c:
        nd={}
        for s,w in dp.items():
            for x in range(ci,256):
                t=s+x
                if t>total: break
                nd[t]=nd.get(t,0)+w
        dp=nd
    return dp.get(total,0)
rng=random.Random(1)
logs=[]
for trial in range(200):
    a=sample_sum2040(rng); b=sample_sum2040(rng)
    c=[min(x,y) for x,y in zip(a,b)]
    p=count_ge(c)/256**16
    logs.append(-math.log2(p))
logs.sort()
print("work log2: min %.1f  p10 %.1f  median %.1f  p90 %.1f  max %.1f"%(logs[0],logs[20],logs[100],logs[180],logs[-1]))
# one signature, for comparison: d must equal a exactly
print("one signature: 128.0 (exact match)")
