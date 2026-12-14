# Introduction

QOP, the Quantum Occluded Pair, is a proposal for a new kind of Bitcoin address. It is built for the day secp256k1 stops being safe, whether that day comes from a quantum computer, from a mathematical breakthrough, or never comes at all.

For a holder, you move your coins to a QOP address once, whenever you like, and keep spending as you do today, for 8.5 vB more than a Taproot spend. From then on a coin that sits still can't be taken by a quantum computer, even if your public keys have leaked through an xpub, a cosigner or a buggy app. If a break ever comes, your wallet switches to a hash-based signature: no coin moves, there's no second fork and no deadline. And you don't have to wait for anyone to announce a break. If you're ever nervous, set your wallet to use the hash-based signature (W) for every spend, today or any day, for about 60 vB more a spend. Your 24 words remain the only backup for your addresses.

Expressed in measured bytes:

- **66 vB** for an everyday spend (E), for as long as secp256k1 holds. (A Taproot spend is 57.5.)
- **126.25 vB** for a quantum-safe spend (W), even while it waits in the mempool.
- **375.25 vB**, once per address, to move coins after restoring a wallet from its seed after a break.

We can liken the relationship between QOP's two keys to that of an organism born with two respiratory systems.

Imagine an organism born with two independent respiratory systems. The first is efficient and serves it throughout its ordinary life. The second is more demanding but relies on an entirely different biological process, and can remain dormant indefinitely.

One day, a pathogen emerges capable of attacking the first respiratory system. Other organisms must adapt to survive, assuming they have enough time. This organism does not need to evolve. It simply begins breathing through its second system, a capability it has possessed since birth. Some members of its species have been breathing this way all along.

A QOP address works on the same principle. Its coins don't need to adapt after a threat appears, because they hold an independent means of survival from the moment the address is created.

Its two keys sit behind one 32-byte hash. E, the first system, is an ordinary Schnorr key, the kind Taproot uses, and it's what you spend with today. W, the second, is a one-time key built from nothing but SHA-256, and it is insulated from elliptic curves. When you spend through W, the Schnorr key stays on your device, so even someone who can break secp256k1 on demand can't steal the coin out of the mempool. E's leaf also has a gate, a 16-byte secret kept with the one-time key, so a Schnorr key that leaks still opens nothing. Both keys come from the seed. A restored wallet signs none of the one-time keys it used before: it moves each address's coins once, through E, or after a break with a dated key chosen by the day, so no server it asks can trick it into signing twice, as long as it has the date right to within a day. [Moving a wallet over](moving.md) walks through what a holder would actually do.

That combination is close to what most people arguing about post-quantum Bitcoin in late 2026 said they wanted. They wanted to keep spending with secp256k1 the way they do now, with no deadline, no tripwire and no wallet state to lose, and they wanted coins that survive if the curve falls. The leading designs each asked holders to accept at least one of those four things. QOP's price is 8.5 vB on the everyday spend, and a device that keeps a note of which one-time keys it has used, which a restore doesn't need.

It also does things before any break. Several coins at one address are spent with one signature, which on December 2026's traffic would cut QOP's own block space by about 5%, and a W signature leaves a signing device nothing to hide a seed in. [Before any break](today.md) covers those and what QOP doesn't change.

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
