# An address, step by step

Here is one QOP address built from scratch and spent both ways, with every byte accounted for. The exact rules are in the specification. `H_tag(x)` below is BIP 340's tagged hash, SHA-256 of the tag hashed twice, followed by x.

## Making the address

The wallet derives two secrets from its seed, each down its own hardened BIP 32 path. The first is an ordinary secp256k1 private key d, with public key P = d·G. The second seeds the sixteen chains of a one-time key, and also gives the gate κ, a 16-byte secret that E's leaf commits to.

W is a small tree of one-time keys: in the default address, three for ordinary spends at positions 0 to 2 and a certificate key for dated keys at position 3. Its keys need public seeds before they can be built, and QOP takes them from the address itself, from the hashes beside W in the tree. In the default address that's E's leaf hash alone, so E comes first.

```text
κ          = H_QOP/wallet/gate(W secret), cut to 16 bytes
g          = H_QOP/gate(κ), cut to 16 bytes
E leaf     = H_TapLeaf(0xe2 || 0x31 || P || g)       P is the 33-byte compressed key
pt         = H_QOP/seed(E leaf), cut to 16 bytes        the tree's seed, from every sibling of W
ps_j       = H_QOP/seed(E leaf || be32(j)), 16 bytes    each key's own seed, j = 0..3
tips_j     = the end of each of key j's 16 chains, every chain step hashed with ps_j
K_j        = H_QOP/key(ps_j || tips_j)               one-time public key j
L_j        = H_QOP/leaf(pt || be32(j) || K_j), 16 bytes, for j = 0..2
L_3        = H_QOP/certleaf(pt || be32(3) || K_3), 16 bytes   the certificate key
A          = H_QOP/node(pt || 1 || be32(0) || L_0 || L_1), 16 bytes
B          = H_QOP/node(pt || 1 || be32(1) || L_2 || L_3), 16 bytes
top        = H_QOP/node(pt || 2 || be32(0) || A || B), 16 bytes
content    = H_QOP/tree(pt || 2 || top)
W leaf     = H_TapLeaf(0xe4 || 0x20 || content)
W node     = H_QOP/sib(first 16 bytes of W leaf)
q          = H_TapBranch(smaller || larger of E leaf and W node)
```

The output is witness version 3 with q as its 32-byte program, `OP_3 <q>`, 34 bytes of scriptPubKey. Version 3 encodes as an "r" in bech32m, so a mainnet QOP address starts with `bc1r`.

```text
                      q  (on the chain)
                   /                    \
          E leaf hash                   W node
     H_TapLeaf(0xe2 || P || g)     H_QOP/sib(W leaf, 16 bytes)
       P and κ stay on              K can't be computed
         the device                 without the seed
```

Building the address costs the wallet one curve multiplication and 4,080 SHA-256 steps for the chains of each one-time key, 16,320 for the four. The certificate key's binder and calendars are built only when a dated key is first needed. A watch-only wallet gets q and nothing else.

## Spending through E

The wallet computes BIP 341's signature message m for the input, the same message a Taproot key-path spend signs. The control block is one byte for the leaf version, 0xe3 (0xe2 with the low bit set), the gate κ, and the first 16 bytes of W's leaf hash. The challenge hashes the control block with κ replaced by g.

```text
c          = 0xe3 || κ || W leaf, first 16 bytes     33 bytes
c̃          = 0xe3 || g || W leaf, first 16 bytes
e          = H_QOP/challenge(R_x || ser(c̃) || m)
signature  = (R_x, s) with s = r + e·d               64 bytes
witness    = [signature, c]
```

A node reads the witness from the end. It takes c, sees leaf version 0xe2, hashes κ to g, recomputes e from R_x, c̃ and m, and recovers P = e⁻¹(s·G − R). It rebuilds E's leaf from P and g, hashes the 16 bytes from c into W's node, hashes the two together, and checks that the result equals q. There is no separate verification step. A forged signature recovers some other key, and the root doesn't match.

The input's non-witness part is the same 41 bytes as any input, 164 weight units. The witness is a count byte, the 64-byte signature with its length byte, and the 33-byte control block with its length byte, 100 weight units. That makes 264 weight units, or 66 vB. A Taproot key-path spend has a 66-byte witness and comes to 57.5.

## Spending through W

The wallet computes the same message m and computes rho from ps and the chain ends, as consensus requires. Then it hashes ps, rho, m and a counter to get sixteen digits, and moves the counter until the digits add up to 2040. The counter is the only thing the signer searches, and it takes the smallest one that works.

```text
rho        = H_QOP/salt(ps || tips), first 8 bytes
digits     = first 16 bytes of H_QOP/digits(ps || rho || m || ctr)   must sum to 2040
signature  = rho || ctr || 16 chain values, value i taken digits[i] steps along chain i
path       = be32(j) || the other leaf at level 1 || the other node at level 2     36 bytes
c          = 0xe5 || E leaf                          33 bytes
witness    = [signature, path, c]                    signature is 266 bytes
```

A node takes c, sees 0xe4, and derives pt from the siblings in c and ps from those siblings and the position j. It recomputes the digits and checks their sum, walks each chain value the rest of the way to its tip, checks that rho is the hash of ps and the tips, and computes K. It hashes K into its tree leaf, walks the path up to the top, builds the content, W's leaf and node, and checks the root. The witness is a count byte, the signature with its 3-byte length, the 36-byte path with its length byte, and the control block with its length byte: 1 + 3 + 266 + 1 + 36 + 1 + 33 = 341 weight units. With the input's 164, the spend is 126.25 vB.

The W spend reveals E's leaf hash and nothing else about E: P and κ are still on the device. Someone who learned P some other way would still need κ to spend through E, a 128-bit search. An E spend reveals P, κ and the start of W's leaf hash, which is why E is only as safe as secp256k1 is at the moment it's spent, and why the address is retired after it.

## Several coins, one signature

Three coins at the same address can go out in one transaction. The first input signs with hash type 0x04, which signs one message for the whole transaction, so its signature is 267 bytes. The other two inputs each carry a witness of the single byte 0x04. After checking every input, the node checks that each follower has an input before it that spent the same q with a 0x04 signature, and that no q has two. From a default address the first input is 126.50 vB, and each follower 41.75.

## A key tree

Every W leaf is a tree of 2^h one-time keys, with h from 1 to 24; the default address above is h = 2. Key j has its own public seed, `H_QOP/seed(siblings || be32(j))`. The keys are hashed into 16-byte tree leaves and pairs are hashed upward with the tree's seed, the level and the position, so every hash in every tree is distinct, and a certificate key's leaf uses its own tag, so no key can serve as both kinds. The W leaf's content is a 32-byte hash of the top. Each level adds 16 bytes to the path, 4 vB: a W spend is 122.25 vB with 2 keys, 126.25 with the default 4, 146.25 with 128 and 158.25 with 1,024. Addresses that will receive often take bigger trees, with the certificate key in the last place.
