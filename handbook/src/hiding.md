# Hiding the key

A quantum computer can only attack a public key it can see. So the first thing to know about any coin is when its key shows, and Bitcoin's answer has changed several times since 2009, not always in the safe direction.

The first coins were paid straight to public keys. Every block reward in 2009 went to a pay-to-public-key output, with the full 65-byte key sitting in the output script. Most of those coins have never moved, including the ones attributed to Satoshi, and their keys have been readable by anyone for seventeen years. They are the first place a quantum attacker would look.

Addresses starting with "1" changed that by locking coins to a 20-byte hash of the key, so the key appears only when the coins are spent. Once it has appeared, though, anything left at the address or sent there later sits behind a known key, which is one more reason wallets moved to a fresh address for every payment. Pay-to-script-hash (BIP 16, 2012) and SegWit (2017) kept the same pattern, a hash first and the key at spend time.

Then Taproot put the key back in the open. A Taproot output is a 32-byte public key. That was a trade made with eyes open. A bare-key spend is as small as a spend gets, a MuSig2 group looks like one signer, and scripts stay folded inside the key until they're needed. In 2021 quantum computers looked far enough away to accept the exposure.

| Output type | Key visible while unspent | Key visible after a spend |
|---|---|---|
| Pay to public key (2009 and 2010) | yes | yes |
| P2PKH, "1" addresses | no | yes, for anything left or sent later |
| P2SH and P2WSH (scripts) | no | yes, for anything left or sent later |
| P2WPKH, "bc1q" addresses | no | yes, for anything left or sent later |
| Taproot, "bc1p" addresses | yes | yes |
| P2MR | no | the used leaf only |
| QOP, "bc1r" addresses | no | through E, P, the gate and part of W's hash; through W, only E's hash |

Every type shows its key while a spend sits in the mempool, except a QOP spend through W.

Keys also leak off the chain. Almost every wallet derives its addresses from one seed with BIP 32, and the extended public key, the xpub, lets anyone compute every public key in the wallet. Xpubs are made to be shared. Watch-only wallets hold them, and so do accounting tools, multisig coordinators, exchanges and Lightning nodes. An xpub in the wrong hands gives up keys that have never touched the chain.

BIP 360's Pay to Merkle Root (P2MR) is the cleanest fix for the on-chain part. It is Taproot with the key path taken out. The output is the root of a tree of scripts, a spend reveals one leaf and its path to the root, and until then no key is on the chain at all. The leaves can hold anything, so most post-quantum designs start from P2MR's tree, and QOP does too. QOP puts it on its own witness version, for reasons in [Getting it into Bitcoin](deployment.md), but the tree and the control block are P2MR's.

The address type can't fix the off-chain part; the wallet has to. If your Schnorr leaf's key comes from an xpub your watch-only wallet holds, anyone who copies the watch-only wallet has it. Anthony Towns made the point for P2MR in June 2026: elliptic curve keys there should be hardened, so no xpub derives them. QOP makes that a rule. The Schnorr key P is a hardened BIP 32 child, which means knowing one key tells you nothing about any other, and P never leaves the signing device. There is no xpub. A watch-only wallet gets the list of address roots instead, 32 bytes per address, which is enough to watch payments and balances. A thief who copies it gets a list of hashes with no key behind any of them.

That is the one real usability cost in QOP, and we took it on purpose. Watch-only setups and coordinators that derive addresses from an xpub switch to a list of roots exported by the signing device.
