# The pair

Start from the obvious argument in the Delving thread, a P2MR address with a Schnorr leaf and a hash-based leaf, and add the rule from [Hiding the key](hiding.md) that the Schnorr key P is hardened and never leaves the device. That still leaves a hole, and it's in the tree itself. Every tree spend shows the leaf it uses and the hash of the leaf beside it. Spend through the hash-based leaf and your transaction shows the Schnorr leaf's hash. An attacker who can break secp256k1 needs only that hash and a signature for P to build a competing spend through the Schnorr leaf, so if they can find P, they win the race.

QOP closes the hole by making each leaf's hash the secret the other leaf needs. E's content is P, so E's hash stays secret as long as P does. W's content is the one-time public key K, which nobody can compute except from your seed or from a signature, so W's hash stays secret until W signs. A spend through E shows W's hash, and a spend through W shows E's hash. Neither spend ever shows the other leaf's key.

![What the chain shows for an unspent QOP coin, a spend through E and a spend through W](img/pair.svg)

Now run the morning when anyone can compute any secp256k1 private key from its public key, instantly.

A coin that hasn't moved shows a 32-byte root. There is no public key anywhere for Shor's algorithm to work on. Even an attacker handed P would still need W's hash to spend through E, and that is a 256-bit hash of a key nobody has seen, 2²⁵⁶ work classically and 2¹²⁸ with Grover.

A spend through W shows the one-time signature, the key K computed from it, and E's hash. The attacker now has W's hash, which is half of an E spend. The other half is a signature for P, and P isn't in the transaction or anywhere else outside your device. E's hash is only a hash of P. The attacker can't sign, and your spend confirms. Their one remaining option is forging the one-time signature, at about 2¹²⁸.

A spend through E shows P and W's hash, and with an instant break the attacker signs their own E spend and outbids yours. E is exactly as safe as secp256k1 is that morning. You choose per spend, 66 vB through E or 126.25 through W.

We ran all three on regtest, plus the case the hardened-key rule exists for. When the test lets the attacker know P, as if it had leaked through an xpub, the attacker reads W's hash out of your W spend in the mempool, signs for E, replaces your transaction and takes the coin. With P hidden, the same attack is rejected and your spend is mined. That test is the reason QOP has no xpubs.

Go back through the replies in the thread. The mempool thief racing a W spend is missing a key that's still on your device. A fee bump never needs a second one-time signature, as [Using it day to day](wallet.md) explains, so E is never used against a W spend. Precomputation needs a target, and an unspent coin offers only a hash. Even the one-time signature's randomness is fixed by secrets that stay hidden until it signs. Multisig cosigners do know each other's keys, so they use [scripts built on the one-time key](scripts.md) instead of E.

A tripwire or a sunset exists to protect coins whose secp256k1 path stays open after the break. In QOP an unspent coin's secp256k1 path is behind a hash nobody can learn, and a W spend never exposes it, so there is nothing to switch off. If the curve breaks, wallets stop offering E and holders carry on with W. No coin is frozen, and nobody has a deadline. The one exception is a payment that reaches an address after every one of its one-time keys has signed: that coin can leave only through E, so after a break it is stuck. A default address has four one-time keys, each spend takes the next, and addresses that may be paid often use bigger trees.

We haven't found this arrangement published anywhere, though most of its parts were. conduition described two-leaf P2MR addresses with a Schnorr leaf and a SPHINCS leaf in March 2026. starius proposed the key-recovery leaf. Espresso Systems' PQSB argued that a one-time hash signature only has to last from broadcast to confirmation. QOP's contribution is the arrangement itself, each leaf's hash serving as the other's secret, with the Schnorr key kept off every channel it could leak through.
