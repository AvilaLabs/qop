# Introduction

QOP, the Quantum Occluded Pair, is a proposal for a new kind of Bitcoin address. It is built for the day secp256k1 stops being safe, whether that day comes from a quantum computer, from a mathematical breakthrough, or never comes at all.

A QOP address holds two keys. One is an ordinary Schnorr key, the kind Taproot uses, and it's what you spend with nearly every time, at 66 vB against Taproot's 57.5. The other is a one-time key built from nothing but SHA-256. It costs 126.25 vB to spend and doesn't care what happens to elliptic curves. What makes the pair work is how the two are stored. Each key's hash is the secret the other one needs. Until you spend, the chain shows a single 32-byte hash and nothing an attacker can work on. When you spend with the one-time key, the Schnorr key stays on your device, so even someone who can break secp256k1 on demand can't steal the coin out of the mempool. Both keys come from the seed phrase and signing changes nothing about them, so 24 words written down today restore every coin twenty years from now, at the same sizes, with nothing but the seed to carry along for everyday use. Each address holds four one-time keys; a restored wallet reads which have signed from the chain and skips one to be safe.

That combination is close to what most people arguing about post-quantum Bitcoin in late 2026 said they wanted. They wanted to keep spending with secp256k1 the way they do now, with no deadline, no tripwire and no wallet state to lose, and they wanted coins that survive if the curve falls. The leading designs each asked holders to accept at least one of those four things. QOP's price is 8.5 vB on the everyday spend.

| If you are | Start with |
|---|---|
| New to how Bitcoin keys work | [The everyday key](everyday.md), then read straight through |
| Following the post-quantum debate | [What breaks](breaks.md), [The pair](pair.md) and [The other proposals](landscape.md) |
| Reviewing the design | [The pair](pair.md), [An address, step by step](walkthrough.md) and [What isn't proved or tested](limits.md) |
| Writing node software | [An address, step by step](walkthrough.md) and [Node rules](node.md) |
| Writing wallet or device software | [An address, step by step](walkthrough.md), [Using it day to day](wallet.md) and [Wallet and device rules](device.md) |
| Running Lightning or multisig | [Scripts, multisig and Lightning](scripts.md) |

Sizes are in virtual bytes (vB) for one input, measured on our patched Bitcoin Core on regtest unless marked otherwise. Security is given as a power of two. Where someone published an idea before us, we name them, including ideas we reached independently. The output type is P2QOP.

The specification, the reference code and the test vectors are at [github.com/AvilaLabs/qop](https://github.com/AvilaLabs/qop), and the Bitcoin Core implementation is branch `qop` of [github.com/AvilaLabs/bitcoin](https://github.com/AvilaLabs/bitcoin/tree/qop).
