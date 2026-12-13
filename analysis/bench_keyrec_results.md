# BIP 340 single verify vs batch verify vs key-recovery "recover"

Machine: Intel(R) Core(TM) i3-N305 (busy: node sync at nice 15 running). Compiler: GCC 15.2.0 (Ubuntu 15.2.0-16ubuntu1), cmake Release (-O2), USE_ASM_X86_64=1, ECMULT_WINDOW_SIZE=15.
Library: libsecp256k1 copied from core_min/src/secp256k1 (the Bitcoin Core vendored copy; its tree already carries a `secp256k1_schnorrsig_recover`, not used here).

Per-signature microseconds, median of 3 repetitions. Within each repetition and each n, verify, recover and batch were run back to back so load affects them alike. Each timed measurement processes 8192 signatures (a batch of n repeated 8192/n times, min 1) drawn cyclically from a pool of 10,000 random valid signatures over 32-byte messages.

| n (batch) | (1) single verify | (3) recover | (2) batch, full cost | speedup (1)/(2) | (3)/(1) |
|---:|---:|---:|---:|---:|---:|
| 1    | 106.14 | 106.34 | 123.92 | 0.86 | 1.002 |
| 2    | 105.06 | 107.48 | 106.60 | 0.99 | 1.023 |
| 4    | 108.93 | 113.90 |  97.12 | 1.12 | 1.046 |
| 8    | 109.23 | 108.77 |  91.52 | 1.19 | 0.996 |
| 16   | 106.37 | 111.83 |  89.92 | 1.18 | 1.051 |
| 64   | 106.75 | 108.74 |  84.97 | 1.26 | 1.019 |
| 256  | 110.11 | 108.87 |  71.26 | 1.55 | 0.989 |
| 1024 | 108.03 | 107.66 |  61.41 | 1.76 | 0.997 |
| 4096 | 105.12 | 108.05 |  58.99 | 1.78 | 1.028 |

Overall: single verify ~105-110 us (the spread is load noise). Recover is within about 5% of single verify at every n (ratio 0.99-1.05, i.e. essentially equal). Batch verification gains up to 1.78x at n=4096 (1.55x at 256, 1.26x at 64), and loses at n=1 (0.86x) because of the extra weight/lift work.

## What each column measures
1. `secp256k1_xonly_pubkey_parse` + public `secp256k1_schnorrsig_verify` (includes challenge hash, P lift, one `secp256k1_ecmult` with s*G - e*P, affine conversion, parity/x check).
2. Complete batch cost, all timed: draw weights; per signature the BIP 340 challenge hash e (tagged SHA-256), a_i*e_i, a_i*s_i, accumulation of -sum(a_i*s_i); then one `secp256k1_ecmult_multi_var` over 2n points (R_i with scalar a_i, P_i with scalar a_i*e_i) with the G term passed as the generator scalar (so 2n+1 terms in total); the lifts of R_i and P_i from x-only (`secp256k1_ge_set_xo_var`, two square roots each signature) happen inside the library's point callback; final check that the result is the point at infinity. Weights: a_1 = 1, the rest random 128-bit (BIP 340 allows 128-bit or 256-bit; 128 chosen). Weights come from xoshiro256** (cheap, not secure; a real verifier would use a CSPRNG or hash, adding a small cost per signature). Scratch space 512 MiB so the library can choose Strauss/Pippenger freely (it picks the algorithm itself).
3. Recover, per signature: lift R (`ge_set_xo_var`), `scalar_inverse_var(e)`, na = -e^-1, ng = s*e^-1, one `secp256k1_ecmult(P = na*R + ng*G)`, `ge_set_gej_var`, compressed 33-byte serialization via `secp256k1_ec_pubkey_serialize`. e is taken as given (precomputed outside the timer); the hash that derives e is not included in (3), whereas (1) includes it (a hash is ~1 us or less, so it does not change the picture). The recovered x was checked against the true key for the first 64 signatures.

## Commands
```
S=${SCRATCH:-$PWD}
CM=$S/cmvenv/lib/python3.14/site-packages/cmake/data/bin/cmake
cp -r $S/core_min/src/secp256k1 $S/secpbench/src
cp $S/secpbench/bench_keyrec.c $S/secpbench/src/src/bench_keyrec.c
# added to src/src/CMakeLists.txt inside if(SECP256K1_BUILD_BENCHMARK): add_executable(bench_keyrec bench_keyrec.c) + target_link_libraries(bench_keyrec secp256k1_precomputed secp256k1_asm)
cd $S/secpbench
systemd-run --user --scope -q -p MemoryMax=4G nice $CM -S src -B build -DCMAKE_BUILD_TYPE=Release -DSECP256K1_BUILD_BENCHMARK=ON -DSECP256K1_BUILD_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF -DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON -DSECP256K1_ENABLE_MODULE_EXTRAKEYS=ON
systemd-run --user --scope -q -p MemoryMax=4G nice $CM --build build -j4 --target bench_keyrec
systemd-run --user --scope -q -p MemoryMax=4G nice ./build/bin/bench_keyrec
```
Program: analysis/bench_keyrec.c (about 70 s run time).
