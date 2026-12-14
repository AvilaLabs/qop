# Before any break

Most people holding bitcoin don't expect secp256k1 to fall any time soon, and for them QOP has to stand on what it does now. Four things change on the day it activates, and a few don't.

## Several coins at one address cost less

A transaction that spends several coins from one QOP address carries one signature. The first input signs a message covering the whole transaction, and every later input from that address is a single byte, a follower, at 41.75 vB. A Taproot input is 57.5 vB however many sit at the same address, and an E input 66.

This happens a lot. In the 900 mainnet blocks from 979,098 to 979,997, mined in December 2026, 21.5% of the 7.28 million inputs spent from the same address as an earlier input in the same transaction. They were in 6.8% of transactions, and 5,234 transactions spent 50 or more coins from one address. Had every input been a QOP spend through E, followers would have saved 4.9% of the block space. Against Taproot the sum comes out the other way. E costs 8.5 vB more than a Taproot input on every input that isn't a follower, and on that traffic an all-QOP chain would take 3.4% more space than an all-Taproot one, down from 8.7% without followers. Against the input types those blocks actually used, it would take 17% less. The script and its output are in the repository's `analysis/` folder.

Developers have wanted signature aggregation across inputs since before Taproot, and drafts for it reached the BIP repository in 2026 (BIPs 458 to 460, the last of which would put it on witness version 2). Blockstream Research's model puts half-aggregation within each transaction at 3.9% of block weight. Aggregation needs every input's public key in the open, which a hidden-key output can't give, and it takes away the individual signature an adaptor signature needs. Followers reach the same-address part of the saving with keys hidden and every address's signature intact. They do nothing for coins at different addresses, or for coinjoins.

They also give a small fee reason to receive more than once at one address, 24.25 vB per extra coin. A reused address is already linked on chain, and sweeping its coins together links nothing new. Reuse is already common with no fee advantage at all, and wallets still hand out a fresh address for each payment.

## A signing device can't hide your seed in a W signature

Every Schnorr and ECDSA signature carries a nonce the signing device chooses. Malicious firmware can choose nonces that leak the seed, and in 2024 the Dark Skippy attack showed two signatures are enough. The defence today is anti-exfil signing, where the host adds randomness to the nonce and checks the device used it, and few devices ship it.

A W signature has nothing to choose. Its chain values are fixed by the key, its rho by the chain values, and its counter by the message, so for a given key and message exactly one signature passes. A host checks that from public data. The guarantee covers keys derived from the seed as the wallet specification says; firmware that built its own trees could plant colliding keys at about 2⁶⁴ work per address to choose between, one bit each. A wallet can mark an account W-only and pay about 60 vB more per spend for signing with no nonce at all. The details, and the one-bit channel left by refusing to sign, are in [Wallet and device rules](device.md). The same setting covers a break nobody has announced, since a W spend in the mempool shows nothing an attacker can use.

## A hedge that doesn't change the curve

Talk of a classical attack on 256-bit curves ran through December 2026, as [The fear and the facts](fear.md) describes, and one answer posted to the mailing list was a new 512-bit curve with 128-byte signatures. QOP keeps secp256k1 for everyday spends and gives every coin a path that doesn't use any curve. A coin held for years doesn't depend on secp256k1 staying as strong as it is today, whatever weakens it.

## Smaller than SegWit version 0

An E input is 66 vB, against 68 for a P2WPKH input. A wallet still on native SegWit version 0 pays slightly less per input after moving, and one on Taproot pays 8.5 vB more.

## What doesn't change

- A weak seed is weak in any output type. The largest self-custody losses of recent years came from seed generation, such as the Milk Sad bug in Libbitcoin Explorer (2023) and a Coldcard firmware bug disclosed in July 2026 that drew seeds from a software random number generator, and an output type can't fix them. Rolling dice for the seed, and checking on a second device that the same rolls give the same addresses, does.
- QOP has no extended public keys, so watch-only wallets take exported batches of addresses instead of deriving them.
- E can't join batch verification, because each recovered key must be computed on its own. Bitcoin Core checks signatures one at a time today; a node that batches later would check E at the unbatched rate.
- Each E input costs 8.5 vB more than a Taproot input.
- A wallet restored from the seed moves each address's coins once, through the Schnorr key while secp256k1 holds and with a dated key after a break, before it carries on at new addresses.
