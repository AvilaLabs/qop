# Node rules

A node that enforces QOP checks every input spending a witness version 3 output with a 32-byte program. The full rules are in the specification. In order, they are these.

1. If the witness has at least two items and the last starts with 0x50, it is the annex, as in BIP 341, and is set aside.
2. If exactly one item remains and it is the single byte 0x04, the input is a follower. It passes for now, and the transaction-level rule decides.
3. Otherwise the last item is the control block. It must be 1 + 32 × depth bytes, with a depth from 0 to 128, and its first byte must have the low bit set. The rest of that byte is the leaf version.
4. The leaf version decides what the remaining items are. Version 0xe2 takes one signature and recovers P. Version 0xe4 takes a signature, plus a tree path in the tree form, and recovers K or the tree's content. Version 0xc0 takes a script and its inputs, as BIP 342 does. An unknown version takes the last remaining item as its content and succeeds if the commitment holds, which keeps room for later upgrades.
5. The leaf hash is folded up the control block's siblings with BIP 341's branch hash, and the result must equal the program.
6. For tapscript leaves, the script then runs under BIP 342's rules. Byte 0xbb stays OP_SUCCESS187 until the second soft fork makes it OP_CHECKSIGQOP.

After every input has passed, the node applies the follower rule. Each program may have at most one input that signed with hash type 0x04, every follower needs such an input for its own program, and that input must come earlier in the transaction.

The signature message is BIP 341's key-path message for E and W, BIP 342's for tapscript, and for hash type 0x04 a single message over the version, locktime, every prevout, amount, scriptPubKey and sequence, every output, and every annex. The 0x04 message has no input index, which is what lets one signature cover every coin at an address.

A W check always costs about 2,060 SHA-256 compressions and an E check one point recovery. Measured through Bitcoin Core's own script verifier on our laptop, an E spend costs 1.05 BIP 340 verifications. A W spend costs 1.2 on a CPU with SHA extensions and 6.4 with the portable SHA-256 code. A block full of W spends asks for less verification work per weight unit than BIP 342 already allows. With the second soft fork, OP_CHECKSIGQOP charges 315 units of tapscript's budget per non-empty signature, plus one unit per four bytes of key-tree path. Timed on whole blocks built to the budget with one script thread, a block of single-key checks takes 1.03 times as long per weight unit as BIP 342's worst block on the portable code, within the spread between runs, and a block of 2²⁴-key checks 0.81 times. Every honest k-of-k script still fits the budget. With SHA extensions the worst opcode block took 0.22 times as long as Taproot's at the first draft's flat 300, a block of W spends 0.15 times and a block of E spends 0.20 times.

The 0x04 message covers every input, so a node builds it once per transaction and reuses it for every input that signed with it. Building it again for each input makes the work grow with the square of the input count, a mistake our own first implementation made (see the evidence chapter). The follower rule is checked by sorting, for the same reason. Successful checks go into the signature cache, as BIP 340 checks do, so a transaction seen in the mempool isn't checked again when its block arrives.

The QOP flag sits in Bitcoin Core's mandatory set with the taproot flag, and mempools treat a QOP failure the way they treat a taproot failure.

Relay policy treats spends of all three leaf versions and followers as standard. Version 3 tapscript keeps version 1's 80-byte limit on stack items; the second soft fork raises it to 388 bytes, enough for a 267-byte signature and a 24-level tree path. The limit applies to what the script consumes, so a long script is fine. An annex on a version 3 spend is non-standard, as it is on version 1. Before activation, nodes don't relay version 3 spends at all.
