# An address, step by step

Here is one QOP address built from scratch and spent both ways, with every byte accounted for. The exact rules are in the specification. `H_tag(x)` below is BIP 340's tagged hash, SHA-256 of the tag hashed twice, followed by x.

## Making the address

The wallet derives two secrets from its seed, each down its own hardened BIP 32 path. The first is an ordinary secp256k1 private key d, with public key P = d·G. The second seeds the sixteen chains of a one-time key.

The one-time key needs a public seed before it can be built, and QOP takes it from the address itself, from the hashes beside W in the tree. In the default address that's E's leaf hash alone, so E comes first.

```text
E leaf     = H_TapLeaf(0xe2 || 0x21 || P)            P is the 33-byte compressed key
ps         = H_QOP/seed(E leaf), cut to 16 bytes        every sibling of W, here just E's leaf
tips       = the end of each of the 16 chains, every chain step hashed with ps
K          = H_QOP/key(ps || tips)                   the one-time public key
W leaf     = H_TapLeaf(0xe4 || 0x20 || K)
q          = H_TapBranch(smaller leaf || larger leaf)
```

The output is witness version 3 with q as its 32-byte program, `OP_3 <q>`, 34 bytes of scriptPubKey. Version 3 encodes as an "r" in bech32m, so a mainnet QOP address starts with `bc1r`.

```text
                      q  (on the chain)
                   /                    \
          E leaf hash                 W leaf hash
     H_TapLeaf(0xe2 || P)        H_TapLeaf(0xe4 || K)
           P stays on                K can't be computed
           the device                without the seed
```

Building the address costs the wallet one curve multiplication and 4,080 SHA-256 steps for the chains of its one-time key, or 16,320 for the four keys of a default address. A watch-only wallet gets q and nothing else.

## Spending through E

The wallet computes BIP 341's signature message m for the input, the same message a Taproot key-path spend signs. The control block is one byte for the leaf version, 0xe3 (0xe2 with the low bit set), followed by the sibling, W's leaf hash.

```text
c          = 0xe3 || W leaf                          33 bytes
e          = H_QOP/challenge(R_x || ser(c) || m)
signature  = (R_x, s) with s = r + e·d               64 bytes
witness    = [signature, c]
```

A node reads the witness from the end. It takes c, sees leaf version 0xe2, recomputes e from R_x, c and m, and recovers P = e⁻¹(s·G − R). It rebuilds E's leaf from P, hashes it with the sibling in c, and checks that the result equals q. There is no separate verification step. A forged signature recovers some other key, and the root doesn't match.

The input's non-witness part is the same 41 bytes as any input, 164 weight units. The witness is a count byte, the 64-byte signature with its length byte, and the 33-byte control block with its length byte, 100 weight units. That makes 264 weight units, or 66 vB. A Taproot key-path spend has a 66-byte witness and comes to 57.5.

## Spending through W

The wallet computes the same message m and computes rho from ps and the chain ends, as consensus requires. Then it hashes ps, rho, m and a counter to get sixteen digits, and moves the counter until the digits add up to 2040. The counter is the only thing the signer searches, and it takes the smallest one that works.

```text
rho        = H_QOP/salt(ps || tips), first 8 bytes
digits     = first 16 bytes of H_QOP/digits(ps || rho || m || ctr)   must sum to 2040
signature  = rho || ctr || 16 chain values, value i taken digits[i] steps along chain i
c          = 0xe5 || E leaf                          33 bytes
witness    = [signature, c]                          signature is 266 bytes
```

A node takes c, sees 0xe4, and derives ps from the siblings in c. It recomputes the digits and checks their sum, walks each chain value the rest of the way to its tip, checks that rho is the hash of ps and the tips, computes K, rebuilds W's leaf and checks the root. The witness is 1 + 3 + 266 + 1 + 33 = 304 weight units, so the spend is 117 vB. That is a single one-time key, the simplest form. The default address holds four of them in a small tree, described at the end of this page, and its W spend carries a 36-byte position and path on top: 126.25 vB.

The W spend reveals E's leaf hash and nothing else about E, and P is still on the device. An E spend reveals P and W's leaf hash, which is why E is only as safe as secp256k1 is at the moment it's spent.

## Several coins, one signature

Three coins at the same address can go out in one transaction. The first input signs with hash type 0x04, which signs one message for the whole transaction, so its signature is 267 bytes. The other two inputs each carry a witness of the single byte 0x04. After checking every input, the node checks that each follower has an input before it that spent the same q with a 0x04 signature, and that no q has two. With a single key the first input is 117.25 vB, and from a default address 126.50. Each follower is 41.75.

## A key tree

A tree-form W leaf holds 2^h one-time keys. Key j has its own public seed, `H_QOP/seed(siblings || be32(j))`. The keys are hashed into 16-byte tree leaves and pairs are hashed upward with the address's seed, the level and the position, so every hash in every tree is distinct. The W leaf's content is a 32-byte hash of the top. A spend adds a second witness item, the 4-byte position j followed by one 16-byte node per level, and the node walks it up to the content before the usual root check.
