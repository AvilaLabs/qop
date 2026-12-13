# How it compares

Hashcover adds SHRINCS checks to P2MR and keeps secp256k1 in ordinary tapscript leaves. Poinsot's design uses P2MR-style trees with a mandatory SHRINCS path, an elliptic curve leaf on P-521 alone or combined with secp256k1, and a tripwire. QOP numbers are measured unless marked. Sizes for the other two designs are our estimates, since neither gives them.

| | Taproot | Hashcover | Poinsot's design | QOP |
|---|---|---|---|---|
| Everyday spend | 57.5 vB | 74.75 vB (est.) | about 100 vB (est.) | 66.00 vB |
| Post-quantum spend | none | about 200 vB with state, about 1,500 vB after a restore (est.) | as Hashcover | 126.25 vB, stateless |
| Each extra coin at the same address | 57.5 vB | 74.75 vB (est.) | about 100 vB (est.) | 41.75 vB |
| Unspent coins if the curve falls | taken | taken through the secp256k1 leaf once its key has been seen | taken through the elliptic curve leaf once its key has been seen, until the tripwire switches those leaves off | out of reach, except coins arriving at an address that has already spent through E |
| A spend in flight if the curve falls | taken | taken through the secp256k1 leaf once its key has been seen | as for unspent coins | out of reach through W |
| Switch-off step or tripwire | none | none, with an opt-in tripwire in Brandon Black's third tier | tripwire | none |
| State a wallet keeps | none | a SHRINCS counter | a SHRINCS counter | none beyond the seed for ordinary use, since every confirmed W spend shows its position on the chain; a backup for keys that sign off-chain, such as a channel's |
| Post-quantum spend after restoring from the seed alone | none | about 1,500 vB (est.) | as Hashcover | 126.25 vB |
| Post-quantum 2-of-3 | none | possible, not sized | possible, not sized | 225.00 vB, with the later opcode fork |
| Post-quantum Lightning | none | possible, not sized | possible, not sized | commitment 244.25 vB, with the later opcode fork |
| Signature schemes | Schnorr | Schnorr, SHRINCS | P-521 alone or with secp256k1, SHRINCS | Schnorr with key recovery, one WOTS+C parameter set |

QOP's everyday spend is 8.5 vB more than Taproot's. Those bytes are the hidden sibling hash and the leaf version, which keep unspent coins out of reach. The post-quantum path has no adaptor signatures, like every hash-based signature. Against a quantum-capable Lightning peer it holds at 2¹²⁸ classically and 2⁶⁴ with Grover, the level of a SHRINCS key that has signed, because the peer holds one-time signatures for the life of the channel. Keys used off-chain, like a channel's, keep a counter and a backup.

Its post-quantum spend is 126.25 vB with no state. Unspent coins and W spends survive a complete break of secp256k1 with nothing switched off, because the Schnorr key never leaves the device. The everyday spend is 8.75 vB smaller than a secp256k1 leaf in P2MR, and several coins at one address cost less than in Taproot.
