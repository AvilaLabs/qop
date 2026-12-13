#define _POSIX_C_SOURCE 200809L
/* Per-signature cost: BIP340 single verify vs batch verify (multi-scalar mult
 * over 2n points + G) vs key-recovery "recover". Built as a sibling of
 * bench_ecmult.c (includes secp256k1.c to reach internal functions). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "secp256k1.c"
#include "../include/secp256k1.h"
#include "../include/secp256k1_extrakeys.h"
#include "../include/secp256k1_schnorrsig.h"

#include "util.h"
#include "hash_impl.h"
#include "field_impl.h"
#include "group_impl.h"
#include "scalar_impl.h"
#include "ecmult_impl.h"

#define NSIG 10000
#define PER_MEASURE 8192 /* signatures processed per timed measurement */
#define REPS 3

static unsigned char sig[NSIG][64], msg[NSIG][32], pkx[NSIG][32];
static secp256k1_context *ctx;
static secp256k1_scratch_space *scratch;

static uint64_t rs[4] = {0x9e3779b97f4a7c15ULL, 0xbf58476d1ce4e5b9ULL, 0x94d049bb133111ebULL, 0x2545f4914f6cdd1dULL};
static uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }
static uint64_t rnd64(void) { /* xoshiro256** (batch weights only; not for production) */
    uint64_t r = rotl(rs[1] * 5, 7) * 9, t = rs[1] << 17;
    rs[2] ^= rs[0]; rs[3] ^= rs[1]; rs[1] ^= rs[2]; rs[0] ^= rs[3]; rs[2] ^= t; rs[3] = rotl(rs[3], 45);
    return r;
}
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmpd(const void *a, const void *b) { double x = *(const double*)a, y = *(const double*)b; return (x > y) - (x < y); }
static double median3(double *v) { qsort(v, REPS, sizeof(double), cmpd); return v[REPS / 2]; }

/* (1) single verify, public API */
static double run_verify(void) {
    size_t i; double t0 = now();
    for (i = 0; i < PER_MEASURE; i++) {
        size_t k = i % NSIG; secp256k1_xonly_pubkey pk;
        if (!secp256k1_xonly_pubkey_parse(ctx, &pk, pkx[k])) abort();
        if (!secp256k1_schnorrsig_verify(ctx, sig[k], msg[k], 32, &pk)) abort();
    }
    return (now() - t0) / PER_MEASURE;
}

/* (2) batch */
typedef struct { size_t base; secp256k1_scalar *a, *ae; } bdata;
static int bcb(secp256k1_scalar *sc, secp256k1_ge *pt, size_t idx, void *d) {
    bdata *b = (bdata*)d; size_t i = idx >> 1, k = (b->base + i) % NSIG; secp256k1_fe x;
    if (idx & 1) { /* lift P */
        if (!secp256k1_fe_set_b32_limit(&x, pkx[k])) return 0;
        if (!secp256k1_ge_set_xo_var(pt, &x, 0)) return 0;
        *sc = b->ae[i];
    } else {       /* lift R */
        if (!secp256k1_fe_set_b32_limit(&x, sig[k])) return 0;
        if (!secp256k1_ge_set_xo_var(pt, &x, 0)) return 0;
        *sc = b->a[i];
    }
    return 1;
}
static double run_batch(size_t n, secp256k1_scalar *a, secp256k1_scalar *ae) {
    size_t reps = PER_MEASURE / n, r, i; double t0 = now();
    if (reps == 0) reps = 1;
    for (r = 0; r < reps; r++) {
        bdata b; secp256k1_scalar gs, e, s, t; secp256k1_gej res; unsigned char w[32];
        b.base = (r * n) % NSIG; b.a = a; b.ae = ae;
        secp256k1_scalar_clear(&gs);
        for (i = 0; i < n; i++) { /* weights + hashes + scalar products */
            size_t k = (b.base + i) % NSIG; int ov;
            if (i == 0) secp256k1_scalar_set_int(&a[0], 1);
            else { memset(w, 0, 16); { uint64_t u = rnd64(), v = rnd64(); memcpy(w + 16, &u, 8); memcpy(w + 24, &v, 8); } /* 128-bit weight */
                   secp256k1_scalar_set_b32(&a[i], w, NULL); }
            secp256k1_schnorrsig_challenge(&ctx->hash_ctx, &e, sig[k], msg[k], 32, pkx[k]);
            secp256k1_scalar_mul(&ae[i], &a[i], &e);
            secp256k1_scalar_set_b32(&s, sig[k] + 32, &ov);
            secp256k1_scalar_mul(&t, &a[i], &s);
            secp256k1_scalar_add(&gs, &gs, &t);
        }
        secp256k1_scalar_negate(&gs, &gs);
        if (!secp256k1_ecmult_multi_var(&ctx->error_callback, scratch, &res, &gs, bcb, &b, 2 * n)) abort();
        if (!secp256k1_gej_is_infinity(&res)) { fprintf(stderr, "batch failed\n"); abort(); }
    }
    return (now() - t0) / (double)(reps * n);
}

/* (3) recover: P = e^-1 (s G - R); affine + compressed serialization */
static secp256k1_scalar es[NSIG];
static volatile unsigned char sink;
static double run_recover(void) {
    size_t i; double t0 = now();
    for (i = 0; i < PER_MEASURE; i++) {
        size_t k = i % NSIG; secp256k1_scalar s, einv, na, ng; secp256k1_fe rx; secp256k1_ge r, p; secp256k1_gej rj, pj;
        unsigned char out[33]; secp256k1_pubkey pub; size_t ol = 33;
        if (!secp256k1_fe_set_b32_limit(&rx, sig[k])) abort();
        if (!secp256k1_ge_set_xo_var(&r, &rx, 0)) abort();
        secp256k1_scalar_set_b32(&s, sig[k] + 32, NULL);
        secp256k1_scalar_inverse_var(&einv, &es[k]);
        secp256k1_scalar_negate(&na, &einv);
        secp256k1_scalar_mul(&ng, &s, &einv);
        secp256k1_gej_set_ge(&rj, &r);
        secp256k1_ecmult(&pj, &rj, &na, &ng);
        secp256k1_ge_set_gej_var(&p, &pj);
        secp256k1_pubkey_save(&pub, &p);
        if (!secp256k1_ec_pubkey_serialize(ctx, out, &ol, &pub, SECP256K1_EC_COMPRESSED)) abort();
        sink = out[1];
        if (i < 64 && memcmp(out + 1, pkx[k], 32) != 0) { fprintf(stderr, "recover mismatch\n"); abort(); }
    }
    return (now() - t0) / PER_MEASURE;
}

int main(void) {
    size_t i, ni, r; int ns[] = {1, 2, 4, 8, 16, 64, 256, 1024, 4096}; size_t NN = sizeof(ns) / sizeof(ns[0]);
    double v[9][REPS], rc[9][REPS], bt[9][REPS]; secp256k1_scalar *a, *ae;
    ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    scratch = secp256k1_scratch_space_create(ctx, (size_t)1 << 29);
    a = malloc(4096 * sizeof(*a)); ae = malloc(4096 * sizeof(*ae));
    for (i = 0; i < NSIG; i++) {
        unsigned char sk[32]; secp256k1_keypair kp; secp256k1_xonly_pubkey xp; unsigned char aux[32] = {0};
        do { for (r = 0; r < 4; r++) { uint64_t u = rnd64(); memcpy(sk + 8 * r, &u, 8); } } while (!secp256k1_keypair_create(ctx, &kp, sk));
        for (r = 0; r < 4; r++) { uint64_t u = rnd64(); memcpy(msg[i] + 8 * r, &u, 8); }
        if (!secp256k1_schnorrsig_sign32(ctx, sig[i], msg[i], &kp, aux)) abort();
        secp256k1_keypair_xonly_pub(ctx, &xp, NULL, &kp);
        secp256k1_xonly_pubkey_serialize(ctx, pkx[i], &xp);
        secp256k1_schnorrsig_challenge(&ctx->hash_ctx, &es[i], sig[i], msg[i], 32, pkx[i]);
    }
    /* recover assumes even-y P; flip handled: compare x only. Non-even P gives -P, same x. */
    run_verify(); run_recover(); /* warm up */
    for (r = 0; r < REPS; r++)
        for (ni = 0; ni < NN; ni++) { /* verify, recover, batch back to back so load hits all alike */
            v[ni][r] = run_verify(); rc[ni][r] = run_recover(); bt[ni][r] = run_batch(ns[ni], a, ae);
        }
    printf("n,verify_us,recover_us,batch_us,speedup,recover_over_verify\n");
    for (ni = 0; ni < NN; ni++) {
        double vm = median3(v[ni]), rm = median3(rc[ni]), bm = median3(bt[ni]);
        printf("%d,%.2f,%.2f,%.2f,%.2f,%.3f\n", ns[ni], vm, rm, bm, vm / bm, rm / vm);
    }
    return 0;
}
