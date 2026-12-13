// H6: cost of the real consensus code for one QOP check, against one BIP 340 verification, for each SHA-256
// implementation Core can select. Inputs are the shared test vectors (valid E, W and OP_CHECKSIGQOP spends).
// Build: see cost_bench.sh. Interleaved batches; reports medians.
#include <core_io.h>
#include <crypto/sha256.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

struct Case {
    std::string name;
    CMutableTransaction mtx;
    std::vector<CTxOut> spent;
};

static const script_verify_flags FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_QOP};

static double TimeInput(const Case& c, int reps)
{
    const CTransaction tx{c.mtx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>(c.spent));
    TransactionSignatureChecker checker(&tx, 0, c.spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
    int ok = 0;
    const auto t0 = std::chrono::steady_clock::now();
    for (int r = 0; r < reps; ++r) {
        txdata.m_qop.Clear();
        ScriptError err;
        ok += VerifyScript(tx.vin[0].scriptSig, c.spent[0].scriptPubKey, &tx.vin[0].scriptWitness, FLAGS, checker, &err);
    }
    const double us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count() / reps;
    if (ok != reps) std::printf("WARNING %s: %d of %d verified\n", c.name.c_str(), ok, reps);
    return us;
}

int main(int argc, char** argv)
{
    std::ifstream f(argv[1]);
    std::stringstream ss;
    ss << f.rdbuf();
    UniValue all;
    all.read(ss.str());
    const std::vector<std::string> wanted{"E spend hash type default", "W single spend hash type default", "script OP_CHECKSIGQOP single key"};
    std::vector<Case> cases;
    for (const auto& w : wanted) {
        for (size_t i = 0; i < all.size(); ++i) {
            if (all[i]["name"].get_str() != w) continue;
            Case c;
            c.name = w;
            DecodeHexTx(c.mtx, all[i]["tx"].get_str());
            const UniValue& sp = all[i]["spent_outputs"];
            for (size_t k = 0; k < sp.size(); ++k) {
                const auto spk = ParseHex(sp[k]["script_pubkey"].get_str());
                c.spent.emplace_back(sp[k]["amount"].getInt<int64_t>(), CScript(spk.begin(), spk.end()));
            }
            cases.push_back(std::move(c));
        }
    }
    if (cases.size() != wanted.size()) {
        std::printf("missing vectors: found %zu of %zu\n", cases.size(), wanted.size());
        for (const auto& c : cases) std::printf("  %s\n", c.name.c_str());
        return 1;
    }

    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    unsigned char sk[32], msg[32], sig[64], xo[32];
    std::fill(sk, sk + 32, 7);
    std::fill(msg, msg + 32, 9);
    secp256k1_keypair kp;
    secp256k1_keypair_create(ctx, &kp, sk);
    secp256k1_schnorrsig_sign32(ctx, sig, msg, &kp, nullptr);
    secp256k1_xonly_pubkey pk;
    secp256k1_keypair_xonly_pub(ctx, &pk, nullptr, &kp);
    secp256k1_xonly_pubkey_serialize(ctx, xo, &pk);

    struct Impl { const char* name; sha256_implementation::UseImplementation use; };
    const Impl impls[] = {{"standard", sha256_implementation::STANDARD},
                          {"sse4", sha256_implementation::USE_SSE4},
                          {"shani", sha256_implementation::USE_SSE4_AND_SHANI}};
    for (const auto& impl : impls) {
        const std::string got = SHA256AutoDetect(impl.use);
        std::vector<double> bip340, per[3];
        for (int b = 0; b < 15; ++b) {
            const int N = 2000;
            const auto t0 = std::chrono::steady_clock::now();
            volatile int s = 0;
            for (int i = 0; i < N; ++i) {
                secp256k1_xonly_pubkey p;
                s += secp256k1_xonly_pubkey_parse(ctx, &p, xo) && secp256k1_schnorrsig_verify(ctx, sig, msg, 32, &p);
            }
            bip340.push_back(std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count() / N);
            for (size_t k = 0; k < cases.size(); ++k) per[k].push_back(TimeInput(cases[k], k == 0 ? 2000 : 400));
        }
        auto med = [](std::vector<double> v) { std::sort(v.begin(), v.end()); return v[v.size() / 2]; };
        const double v = med(bip340);
        std::printf("impl %-8s (%s): BIP340 verify %.2f us", impl.name, got.c_str(), v);
        for (size_t k = 0; k < cases.size(); ++k) std::printf(" | %s %.2f us = %.2fx", cases[k].name.c_str(), med(per[k]), med(per[k]) / v);
        std::printf("\n");
    }
    secp256k1_context_destroy(ctx);
    return 0;
}
