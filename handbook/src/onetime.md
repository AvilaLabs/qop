# The one-time key

QOP's second key, the W leaf, is a hash-based one-time signature. The idea is older than Bitcoin and older than the web, and it is still the most conservative signature anyone knows how to build.

Leslie Lamport described it in 1979. To sign one bit, make two random secrets and publish their hashes. Reveal the first secret to sign a 0 and the second to sign a 1. Anyone can hash what you revealed and compare it with what you published, and forging means inverting the hash. Use 256 pairs to sign a 256-bit message hash and you have a signature that rests on the hash function and nothing else. A Lamport key can sign only once. Sign two different messages and you've revealed both secrets for some bits, and an attacker can mix them into signatures you never made.

Ralph Merkle, building on an idea of Robert Winternitz, made the signatures far smaller with hash chains. Hash a secret 255 times and publish the end. To sign a digit d between 0 and 255, reveal the value d steps in, and the verifier hashes it the rest of the way to see if it lands on the end. Anyone could take a revealed value and hash it a few more times, which signs a larger digit, so Winternitz also signs a checksum that moves the other way. Pushing a message digit up forces a checksum digit down, and going down a chain means inverting the hash.

![One Winternitz hash chain](img/chain.svg)

Andreas Hülsing's WOTS+ (2013) mixed a public seed and the position into every hash, which turns each step of each chain into a separate target and lets the hashes be shorter. WOTS+C, the version QOP uses, drops the checksum altogether. The signer appends a counter to the message and keeps bumping it until the digits add up to a fixed total, and with the total fixed, raising any digit forces another down. Mikhail Kudinov and Jonas Nick analysed WOTS+C for Bitcoin in 2025, and their SHRINCS is built on it.

QOP's version has one fixed shape, sixteen chains of 255 steps with 16-byte values. A message's sixteen one-byte digits must add up to exactly 2040, which takes the signer about 750 tries of the counter on average. The signature is an 8-byte value called rho, the 2-byte counter and the sixteen chain values, 266 bytes in all. The verifier hashes each value to the end of its chain, exactly 2040 hashes for any signature, valid or not, and computes the public key K from the chain ends. Since the verifier computes K, the transaction doesn't carry it. A W spend from a default address is 126.25 vB, and 117 from an address with a single one-time key.

The values are 128 bits, the level of SHRINCS and of NIST's category 1, which is 2¹²⁸ work classically and 2⁶⁴ with Grover. That would be thin for a key left exposed for a decade. A W key only has to hold for the minutes a spend waits in the mempool. By Kudinov and Nick's count, breaking a W spend within an hour takes about 2⁶¹ quantum computers running in parallel, where a key exposed for ten years takes about 2²⁹. Until it signs, a W key sits behind a full 256-bit hash like everything else in the address.

QOP makes one change to WOTS+C as it is usually described. Normally the signer picks rho freely. In QOP, consensus requires rho to be a hash of the public seed and the secret chain ends, so the signer has no say in it and nobody else can predict it. Signing becomes deterministic, and the same key and transaction always give the same bytes. We wanted that for two reasons. A signing device with no free choices has no hidden channel to leak its secrets through. And a coordinator or coinjoin partner who wants to trick you can't search ahead of time for two messages that share digits, because the digits depend on a rho nobody can know until you've signed. Searching blind would cost about 2¹²⁸.

The one rule that can't bend is in the name. Two signatures from the same W key on different messages let a forger mix chain values, and the work to forge a third drops to about 2²⁹ hashes for a typical pair, about a minute on a laptop. Every wallet rule in [Using it day to day](wallet.md) is there to keep a W key from signing twice.

Some addresses need many signatures: a donation address, a wallet's change addresses, anything that may have to sign again after a failed attempt. For those the W leaf holds a Merkle tree of 2^h one-time keys, with h anywhere from 1 to 24. That is Merkle's other idea from 1979, and the basis of the XMSS and LMS standards. A spend shows which key it used and one 16-byte node per level.

| Keys in the address | vB per W spend |
|---|---|
| 1 | 117.00 |
| 2 | 122.25 |
| 128 | 146.25 |
| 1,024 | 158.25 |
| 65,536 | 182.75 (computed) |

In an 8-key tree, a spend with key 5 carries three nodes, and the node recomputes the rest.

![A spend from key 5 of an 8-key tree](img/tree.svg)

The nodes are 16 bytes rather than 32 because the owner builds the whole tree. No attacker chooses any value in it, so forging a node means finding a second preimage of one specific tweaked hash, about 2¹²⁸ and 2⁶⁴ like the one-time key. Every node hash names its level and position, so one guess can only ever hit one node and a tall tree is no easier than a short one. The attack is open only during the minutes the spend is in flight. Mateos' WOTS-Tree paper (2026) proposed trees of one-time keys for Bitcoin, 128-bit nodes included. We arrived at the same structure independently, and Mateos published first. A tree wallet keeps a single number, the next unused position. Every spend writes its position on the chain, so a wallet restored from seed reads back where it left off, and skips one more in case a signature left the wallet and never reached the chain. Keys that sign off the chain, for channels and pre-signed spends, also keep a backup, as [Using it day to day](wallet.md) explains.

SHRINCS, from Jonas Nick and Mikhail Kudinov and since drafted as a BIP by a working group, takes WOTS+C further than QOP does. Its stateful signatures start at about 324 bytes in the original post and 548 bytes in the BIP draft, with a tree the wallet tracks, and a restored wallet that has lost track falls back to a stateless signature of 5,777 bytes in the draft. QOP needs no stateless fallback: a default address has four one-time keys, a restored wallet finds its place from the chain, and a coin that arrives after the last key has signed can still leave through the [Schnorr leaf](pair.md) while secp256k1 holds.
