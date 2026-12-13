# Scripts, multisig and Lightning

One person with one wallet needs only E and W. Shared custody, timelocks and Lightning need scripts, and scripts bring a new problem, because in a script other people know your keys.

QOP addresses can hold ordinary tapscript leaves, version 0xc0, which behave exactly like BIP 342 tapscript today. A timelock or a Schnorr multisig works the way it always has, with the same secp256k1 exposure it always had.

For post-quantum scripts we propose one opcode, OP_CHECKSIGQOP, on the unused byte 0xbb, as a second soft fork after the first. The first one, the address with E and W, doesn't need it, so it can be judged and activated on its own. It exists only inside QOP's tapscript leaves, and in Taproot scripts 0xbb keeps its current meaning, which we checked on regtest. The opcode checks a W signature against a 48-byte key, the 16-byte public seed followed by the full 32-byte one-time key or key-tree root. An empty signature with an empty path pushes false, so k-of-n scripts count signatures the usual way. Anything in the path beside an empty signature fails the script, so nobody passing the transaction along can pad a cosigner's unused slot. Maxim Orlovsky proposed new signature opcodes in a P2MR tapscript leaf in December 2026. We arrived at the same approach independently, and Orlovsky published first.

| Script spend | vB |
|---|---|
| One W key | 130.00 |
| One key from a 16-key tree | 147.00 |
| One key from a 2²⁴-key tree | 227.50 |
| 2-of-3, two signing | 225.00 |
| Schnorr and W together | 154.75 |

Each check costs 315 units of tapscript's signature budget, plus one unit for every four bytes of key-tree path (97 more for a tree of 2²⁴ keys), and getting those numbers right took some care. A W check is about 2,060 SHA-256 compressions. On a processor without SHA instructions that's roughly six Schnorr checks' worth of work, and on one with them a little over one. We built the worst blocks a script can make, repeating one check until the budget runs out, and timed them in Bitcoin Core. With the portable SHA-256 code, a block of single-key checks takes 1.03 times as long per weight unit as the worst Taproot block, within the spread between runs, and a block of 2²⁴-key checks 0.81 times. At the first draft's flat 300 units those figures were 1.04 to 1.06 and 1.11, because a script can push one path and check it again and again. With SHA instructions every case was under a quarter of Taproot's worst at the flat 300. Honest scripts carry their own signature and path as witness data, so they never come near the limit.

The 48-byte key is a deliberate expense. Cosigners hold each other's keys for as long as the multisig exists, which can be years. If the opcode compared only 16 bytes of the one-time key, a cosigner with a quantum computer would have all that time to search for a different key that matches, at about 2⁶⁴ work. Comparing all 32 bytes pushes that to 2¹²⁸, for 4 vB per key. For a key that hasn't signed, which is nearly every key in a custody setup, that is the number that holds.

Lightning was the hard case, and it's where we first got something wrong. In a channel each peer holds the other's signature on every state, so either side can close alone. Under QOP those are one-time signatures from key trees, one position per state per side. We first proposed wider tree nodes to protect channels, then worked out that they bought nothing. Your peer already holds one of your one-time signatures, and their best attack is forging a second signature from that key, which costs the one-time signature's own bound, 2¹²⁸ classically and 2⁶⁴ with Grover, for as long as the channel stays open. That is the level of a SHRINCS key that has signed. Raising it would take one-time signatures of about 530 bytes, so we left it there.

Revocation, which punishes a peer who broadcasts an old state, never needed an elliptic curve. Each revoked state can be swept by whoever holds the secret the cheater handed over when the channel moved on, and a plain hash check enforces it. We built a full channel on regtest. A revoked commitment went out and the honest peer swept it through the revocation path. An honest close paid out after its delay, and a sweep with the wrong secret was rejected.

| Channel transaction | vB |
|---|---|
| Commitment, spending the 2-of-2 | 244.25 |
| Revocation sweep | 160.00 |
| Delayed spend after an honest close | 143.75 |

Every signature takes its own tree position. A state with no pending HTLCs uses two, which with trees of up to 2²⁴ keys gives a channel about 8.4 million states; each pending HTLC adds one position in each side's HTLC key tree for that state, and a penalty sweep takes one position per output it spends. Routed payments keep using hash locks, as Lightning does today, since PTLCs need adaptor signatures and hash-based signatures don't have them. Olaoluwa Osuntokun sketched post-quantum Lightning scripts along these lines in May 2026.
