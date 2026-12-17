```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: Pay to Quantum Occluded Pair (P2QOP)
  Authors: Connor Avila <Connoravila@gmail.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
```

## Abstract

This document specifies P2QOP, an output type on witness version 3 whose program commits to two keys: a secp256k1 Schnorr key (E) and a hash-based one-time key (W). E's public key is recovered from its signature, so neither key is on chain until it signs, and a spend through one shows only a hash of the other. E's leaf also commits to a 16-byte secret kept with W's seed, so knowing E's public key is not enough to spend through E. An E spend is 66.00 vB, and a W spend from a default address of four one-time keys 126.25 vB. A new signature-hash type, 0x04, signs one message covering the whole transaction, so each further coin at the same address is spent with a one-byte witness, 41.75 vB per input.

## Motivation

A Taproot output shows its public key from the moment it is created. Anyone who can compute discrete logarithms on secp256k1, with a quantum computer or through a classical advance, can take it at leisure. Hiding keys behind a hash, as BIP 360 does, closes that, but an elliptic curve key still appears while its spend waits in the mempool, and a key that has leaked off the chain, through an extended public key, a cosigner or a service, is exposed regardless.

P2QOP keeps secp256k1 for everyday spends and gives every coin a second path that doesn't depend on it. E's key comes only from hardened derivation and never leaves the signing device, and E's leaf also requires a secret that only an E spend reveals, so a leaked key alone opens nothing. W's key is a hash, and a W spend carries nothing that helps anyone spend through E. If secp256k1 fails, wallets stop using E and coins leave through W. The exception is a coin at an address whose P has been shown by an E signature, which the wallet requirements keep from happening (section 8, "Keys shown by E"). Nothing at the consensus level has a deadline, a freeze or a trigger.

The structure is useful before any break:
- **Consolidation.** In mainnet blocks 979,098 to 979,997, 21.5% of inputs spent from the same address as an earlier input in the same transaction. Each would be a 41.75 vB follower, 24.25 vB less than an E input and 15.75 less than a Taproot input (Rationale, "Followers", which also nets this against E's 8.5 vB over Taproot).
- **Signing devices.** A W signature is fully determined by the key and the message, so for keys derived as `qop-wallet.md` specifies, firmware has no bits to hide data in, and the coordinating host checks the signature from public data (`qop-wallet.md` section 4).
- **Long-held coins.** A coin's recovery path doesn't depend on secp256k1 staying as strong as it is today.

## Specification

P2QOP adds one output type on witness version 3. It has three leaf versions: E, a secp256k1 Schnorr leaf whose key is recovered from the signature (0xe2); W, a 128-bit hash-based one-time key of the Winternitz family (0xe4); and ordinary tapscript (0xc0). Everything not stated here follows BIP 341 and BIP 342.

A companion document, `qop-scripts.md`, defines OP_CHECKSIGQOP, a hash-based signature check for tapscript. We propose that both activate together, as one soft fork. They are written separately so that each can be reviewed, and if reviewers prefer, activated, on its own: nothing here depends on the opcode.

### Notation

- `H_X(x)` is BIP 340's tagged hash with tag string "X": SHA256(SHA256("X") || SHA256("X") || x). The tags used are "TapLeaf" and "TapBranch" (as in BIP 341) and "QOP/challenge", "QOP/gate", "QOP/sib", "QOP/seed", "QOP/digits", "QOP/salt", "QOP/key", "QOP/leaf", "QOP/node", "QOP/tree", "QOP/txwide", "QOP/certleaf", "QOP/cert", "QOP/era" and "QOP/dseed".
- `||` is concatenation, and `x[a:b]` is bytes a to b − 1 of x.
- `ser(x)` is compact_size(len(x)) || x.
- `byte(x)` is one byte. `be16(x)` and `be32(x)` are unsigned big-endian and `le32(x)` little-endian. `int(x)` reads a byte string as an unsigned big-endian integer, as in BIP 340.
- G, n and p are secp256k1's generator, group order and field size. `ser33(P)` is a point's 33-byte compressed encoding, as in SEC 1.
- A *lead* is an input whose E or W signature uses hash type 0x04. A *follower* is an input whose witness is the single byte 0x04; it spends the same program as a lead earlier in the transaction (section 5).

### 1. Output
- A witness version 3 output with a 32-byte program `q`. `q` is the root of a tree of leaves.
- **Leaf hash:** `H_TapLeaf(v || ser(content))`, where `v` is the leaf version.
- **Branch hash:** `H_TapBranch(min(a, b) || max(a, b))`, where `a` and `b` are the two child hashes, compared as byte strings.
- There is no key path and no internal key.
- Version 3 outputs with a program of any other length, and version 3 inside P2SH, stay unencumbered for later upgrades, as today.

### 2. Spending
Let `stack` be the witness stack of an input spending `q`.

1. **Annex.** If `stack` has at least two items and the last one starts with 0x50, remove it. It is the annex, its 0x50 byte included, as in BIP 341.
2. **Follower.** If exactly one item remains and it is the single byte 0x04, the input is a follower. Its own check succeeds, and section 5 decides whether the transaction is valid.
3. **Control block.** Otherwise fail if fewer than two items remain. Remove the last item; it is the control block `c`.
   - Fail unless the low bit of `c[0]` is 1. The leaf version is `v = c[0] & 0xfe`, so control blocks start with 0xe3 for E, 0xe5 for W and 0xc1 for tapscript.
   - For E, fail unless `len(c)` is 33, or `17 + 32·d` with 0 ≤ d ≤ 127 (section 3.1).
   - For every other version, fail unless `len(c) = 1 + 32·depth` with 0 ≤ depth ≤ 128. The *path* is the list of 32-byte nodes of `c[1:]`.
4. **Leaf.**
   - For 0xe2 and 0xe4, run the check of section 3.1 or 3.2 on the remaining items. It fails or gives `content`.
   - For 0xc0, `content` is the last remaining item, the script.
   - For any other version, `content` is the last remaining item, and the items below it are not constrained.
5. **Commitment.** `k = H_TapLeaf(v || ser(content))`. For W, `k = H_QOP/sib(k[0:16])`: a W leaf enters the tree through this hash. For each node `x` of the path in order (for E, the path of section 3.1), `k = H_TapBranch(min(k, x) || max(k, x))`. Fail unless `k = q`.
6. **Execution.**
   - For 0xe2 and 0xe4, the input succeeds.
   - For 0xc0, the script runs as in section 3.3.
   - For any other version, the input succeeds. This keeps room for new leaf versions.

### 3. Leaf versions

A 64-byte E signature or a 266-byte W signature has hash type 0x00. A 65-byte E signature or a 267-byte W signature has its last byte as the hash type, which must not be 0x00. Hash type 0x04 therefore always uses the longer form.

#### 3.1 0xe2, Schnorr with key recovery (E)
- **Stack:** exactly one item, the signature `sig`, of 64 or 65 bytes.
- **Control block.** `c = c[0] || κ || rest`, where `κ = c[1:17]` is the 16-byte *gate*.
  - Pair form, `len(c) = 33`: `rest` is 16 bytes, the first 16 bytes of the sibling W leaf's hash, and the path is the single node `H_QOP/sib(rest)`.
  - Tree form, `len(c) = 17 + 32·d`: the path is the d 32-byte nodes of `rest`.
- **Gate.** `g = H_QOP/gate(κ)[0:16]`, and `c̃ = c[0] || g || rest`, the control block with the gate replaced by its hash.
- **Message `m`.**
  - Hash type 0x04: the transaction-wide message (section 4).
  - Any other hash type: BIP 341's signature message for a key-path spend (ext_flag 0). BIP 341's hash-type rules apply: an undefined hash type fails, and so does SIGHASH_SINGLE without a matching output.
- **Recovery.**
  - `R_x = sig[0:32]`. Fail unless `int(R_x) < p` and it is the x-coordinate of a curve point. `R` is that point with even y.
  - `s = int(sig[32:64])`. Fail if `s ≥ n`.
  - `e = int(H_QOP/challenge(R_x || ser(c̃) || m)) mod n`. Fail if `e = 0`.
  - `P = e⁻¹·(s·G − R)`. Fail if `P` is the point at infinity.
- **content** = the 33-byte compressed encoding of `P`, followed by `g`: 49 bytes.

#### 3.2 0xe4, one-time key (W)
- **Stack.**
  - Tree form: two items, `sig` then `path`, where `path = be32(j) || N_1 || … || N_h` with 1 ≤ h ≤ 24, each `N_l` 16 bytes, and j < 2^h. So `len(path) = 4 + 16h`.
  - Dated form: six items, `sig`, `dpath`, `esig`, `epath`, `csig`, `path`, checked as in section 3.2.1.
  - Fail on any other count or length. A 4-byte `path` (h = 0), h > 24 and j ≥ 2^h fail.
- **Signature.** `sig` is 266 or 267 bytes. Within the first 266:
  - `rho = sig[0:8]`;
  - `ctr = sig[8:10]`, used as the raw two bytes;
  - `σ_i = sig[10 + 16i : 26 + 16i]` for i = 0..15.
- **Public seed.** Fail if depth = 0. Let `pt = H_QOP/seed(c[1:])[0:16]`, a hash of the whole sibling list. `ps = H_QOP/seed(c[1:] || be32(j))[0:16]`, a different seed for every key.
- **Message `m`.** As for E: the transaction-wide message for hash type 0x04, otherwise BIP 341's key-path message.
- **Digits.**
  - `d = H_QOP/digits(ps || rho || m || ctr)`, and `a_i = d[i]` for i = 0..15, each a byte from 0 to 255.
  - Fail unless `a_0 + … + a_15 = 2040`.
- **Chains.**
  - Define `F(i, u, x) = SHA256(ps || be16(i) || be16(u) || x)[0:16]`, where u is the step.
  - For each i, start from `t = σ_i` and apply `t = F(i, u, t)` for u = a_i, …, 254 in order. Call the result `tip_i`. A digit of 255 means no steps.
  - Let `tips = tip_0 || … || tip_15`.
- **Salt.** Fail unless `rho = H_QOP/salt(ps || tips)[0:8]`.
- **Key.** `K = H_QOP/key(ps || tips)`.
- **content.**
  - `r = H_QOP/leaf(pt || be32(j) || K)[0:16]`.
  - For l = 1..h: let `b = (j >> (l − 1)) & 1`, and set `r = H_QOP/node(pt || byte(l) || be32(j >> l) || left || right)[0:16]`, where `(left, right) = (r, N_l)` if b = 0 and `(N_l, r)` if b = 1.
  - content = `H_QOP/tree(pt || byte(h) || r)`, all 32 bytes.
- **Recover(sig, m, ps).** The steps from Digits to Key, applied to a 266-byte signature, a message and a public seed, either fail or give `K`. Section 3.2.1 uses them for its three signatures.
- **Cost.** Once the digits sum to 2040, the chains take exactly 16 × 255 − 2040 = 2040 steps of `F`, one SHA-256 compression each: about 2,060 compressions per signature with the tagged hashes, whether the signature then passes or not. A signature whose digits don't sum to 2040 fails after one hash.

#### 3.2.1 Dated form of W

The dated form lets a key that a wallet can choose from the date alone sign a transaction. A tree's position `j` may hold a *certificate key* instead of an ordinary key. The certificate key signs one fixed message, which commits to a *binder* of 2^14 era keys. Each era key signs one fixed message, which commits to a *calendar* of 2^14 day keys. A day key signs the transaction. Every one-time key here signs one message only: the certificate and era keys sign messages fixed by their own trees, and day `t`'s key signs only during day `t`, which section 5 and section 8 enforce.

- **Items.** `path` is parsed as in the tree form, giving `j`, `h` and `N_1 … N_h`. `dpath = be32(i) || D_1 || … || D_14` and `epath = be32(e) || B_1 || … || B_14`, each 228 bytes, with i < 2^14 and e < 2^14. `sig` is 266 or 267 bytes, as in section 3.2. `esig` and `csig` are 266 bytes. Fail on any other length.
- **Seeds and tweaks.** With `pt` as in section 3.2:
  - binder tweak `pb = H_QOP/dseed(pt || be32(j) || byte(1))[0:16]`;
  - calendar tweak `pd = H_QOP/dseed(pt || be32(j) || byte(2) || be32(e))[0:16]`;
  - era key seed `pe = H_QOP/dseed(pt || be32(j) || byte(3) || be32(e))[0:16]`;
  - day key seed `pk = H_QOP/dseed(pt || be32(j) || byte(4) || be32(e) || be32(i))[0:16]`;
  - certificate key seed `pc = H_QOP/seed(c[1:] || be32(j))[0:16]`, the seed an ordinary key at `j` would have.
- **Up(tw, x, r, nodes).** For l = 1..len(nodes), with `b = (x >> (l − 1)) & 1`, set `r = H_QOP/node(tw || byte(l) || be32(x >> l) || left || right)[0:16]`, where `(left, right) = (r, nodes_l)` if b = 0 and `(nodes_l, r)` if b = 1. This is the tree-form walk of section 3.2 with tweak `tw` in place of `pt`.
- **Day key.** `K_d = Recover(sig[0:266], m, pk)`, with `m` and the hash type as in section 3.2. `r_d = Up(pd, i, H_QOP/leaf(pd || be32(i) || K_d)[0:16], D)`.
- **Era key.** `K_e = Recover(esig, H_QOP/era(pd || r_d), pe)`. `r_b = Up(pb, e, H_QOP/leaf(pb || be32(e) || K_e)[0:16], B)`.
- **Certificate key.** `K_c = Recover(csig, H_QOP/cert(pb || r_b), pc)`. `r = Up(pt, j, H_QOP/certleaf(pt || be32(j) || K_c)[0:16], N)`. The leaf tag differs from an ordinary key's, so no key can serve as both.
- **content** = `H_QOP/tree(pt || byte(h) || r)`, as in the tree form.
- **Day.** The input's *day* is `t = e·2^14 + i`, and its *horizon* is `T = B0 + 144·t`, where `B0` is the height of the first block in which this deployment's rules are enforced. Section 5 limits what the input may spend to coins created at least 100 blocks below `T`, at heights up to `T − 100`. `T` can exceed 2^32 for late eras, so implementations compute it in 64 bits.
- **Cost.** Three signatures: about 6,180 compressions for the chains and 34 + h for the trees, over a witness of about 1,330 bytes. That is fewer compressions per witness byte than an ordinary W spend.

#### 3.3 0xc0, tapscript
- As BIP 342, with the script `content` and the remaining items as the initial stack.
- The signature message is BIP 342's, with ext_flag 1 and the tapleaf hash computed as in section 1.
- Hash type 0x04 is not defined in tapscript, so a signature with it fails, as any undefined hash type does under BIP 342.
- The validation-weight budget and the stack limits are unchanged.
- OP_SUCCESSx is unchanged. 0xbb stays OP_SUCCESS187.

### 4. Transaction-wide message (hash type 0x04)
- Hash type 0x04 is valid only on E and W signatures.
- The message is the same for every input:

      H_QOP/txwide(le32(version) || le32(locktime) || sha_prevouts || sha_amounts || sha_scriptpubkeys
                   || sha_sequences || sha_outputs || sha_annexes)

- `version` is the transaction's signed 32-bit version in two's complement. The five `sha_` values before `sha_annexes` are BIP 341's.
- `sha_annexes` is SHA256 of the concatenation, over all inputs in order, of one entry per input:
  - `0x01 || SHA256(ser(annex))`, if the input spends a scriptPubKey of exactly `OP_1 <32 bytes>` or `OP_3 <32 bytes>` and has an annex by the rule of section 2 step 1 (at least two witness items, the last starting 0x50). Followers' annexes count.
  - `0x00` otherwise. A one-item witness whose item starts with 0x50 has no annex.
- The message has no input index, no leaf hash and no spend type. Section 5 fixes which input carries it.

### 5. Facts and followers
- A *fact* is recorded for an input when its E or W check with hash type 0x04 succeeds and the whole input succeeds, commitment included. An *open fact* is recorded for an input that succeeds through an unknown leaf version (section 2, step 6). Both are keyed by the program `q` the input spent and hold the input's index.
- After every input has passed, a transaction is invalid unless all of the following hold:
  1. Each program has at most one fact. Two inputs with identical lead witnesses for one program are two facts, and fail. Open facts don't count here.
  2. Every follower's program has a fact or an open fact.
  3. One of them has an input index lower than the follower's.
- So the signature sits in the lowest-indexed input of its program, and a follower costs no signature check.
- Open facts let a later soft fork give a new leaf version followers of its own. They take nothing away today: an input that spends `q` through an unknown leaf version shows a leaf that anyone can then use for every coin at `q`.
- Tools that check inputs one at a time, such as PSBT finalizers, apply this rule too: a follower passes on its own and is valid only with its lead.
- **Dated spends.** An input that succeeds through the dated form of section 3.2.1 with horizon `T` is valid only in a block at height `T` or above, and only if the coin it spends was created at a height of at most `T − 100`. If it is a lead, every follower whose fact it is must also spend a coin created at a height of at most `T − 100`. The height of a coin created in the same block as the spend is that block's height, and in the mempool it is the height of the next block, as BIP 68 counts heights; a spend in the mempool is likewise judged at the next block's height. Like BIP 68's check, this one reads the coins' heights in the chain being validated, so it is evaluated with the block or the mempool, outside any cache of script or signature checks, and a node re-evaluates it for mempool transactions after a reorg.
- So a day key authorizes only coins that existed before its day began. A second signature from one day key, however it came about, can spend nothing created after that day.

### 6. Resource limits
- E and W inputs have no validation-weight budget. Tapscript leaves keep BIP 342's.
- A node computes the transaction-wide message at most once per transaction, and checks the rule of section 5 in time linear in the number of inputs, for example by sorting the facts by program.
- A node may cache successful E and W checks as it caches BIP 340 checks. The cache entry commits to every byte the check reads: the leaf version, `m`, the program, the signature, the tree path if there is one, the dated form's other four items, and the control block.

### 7. Policy (not consensus)
- Spends of the three leaf versions, the dated form included, and followers, are standard.
- A dated input, or a follower of a dated lead, that spends an unconfirmed coin is non-standard, since the block that confirms the parent may lie above `T − 100`. Section 5's rule is re-checked for mempool transactions after a reorg.
- An annex on a version 3 spend is non-standard, as on version 1.
- Before activation, spends of 32-byte version 3 programs are non-standard. Other spends are unaffected.
- Unknown leaf versions, and version 3 programs of other lengths, are non-standard, as BIP 342 treats upgradable features.
- Stack items in version 3 tapscript keep version 1's 80-byte standardness limit.
- The P2QOP verification flag is in Bitcoin Core's mandatory set, as the taproot flag is. Mempool and relay treat a P2QOP failure as they treat a taproot failure.

### 8. Wallet requirements
These are not consensus. A wallet that creates P2QOP outputs follows them, and the security argument (`analysis/proofs.md` section 8) assumes them. `qop-wallet.md` gives the derivation, descriptors, PSBT fields and device rules that carry them out.

- **Hardened keys.** Both keys are hardened BIP 32 children, and the E public key never leaves the signing device. There is no xpub.
- **Partner hashes.**
  - The default address is `[E, W]`.
  - E's control block holds W's leaf hash, which is secret until W signs.
  - W's control block holds E's leaf hash, which goes into `ps` with every other sibling. Two addresses never share an E key or a W control block.
  - Two addresses never share an E control block either. The default address's holds its own κ and W leaf, so this holds by construction; a wallet that builds other trees, a group's in the tree form for instance, keeps their E control blocks distinct, since under 0x04 one signature would also be valid for a related key at another program with the same control block (`analysis/proofs.md` section 2).
  - E's gate κ comes from the W seed (`qop-wallet.md` section 1), never from E's private key, and leaves the device only inside an E spend.
  - Every tree that holds a W key also holds that address's E leaf, so `ps` is unique to the address. A layout like [W, T], with a script T that others use too, would give every user of T the same `ps`, and a forger would attack all their keys at once.
  - Every other leaf beside W is hash-based, or its content is as secret as P. A leaf with a secp256k1 key that someone else knows, such as a cosigner's, lets them race a W spend after a break, since the W spend shows the rest of that leaf's control block, unless the leaf also needs a secret only the owner holds (`qop-wallet.md` section 2, gated scripts).
- **Trees without W.** The same holds for a group's tree, whose post-quantum path is a script leaf: a tapscript leaf with secp256k1 keys that its members, a coordinator or anyone else holding the descriptor know is gated, or its coins are open to all of them after a break. A MuSig2 or FROST key in E is gated by κ, which only the address's builder holds.
- **One signature per W key.** Every rule here serves one: a W key signs one message, ever. Any signature that leaves the device counts as used, whether or not it is broadcast. The signing device's record of positions enforces this, and the record is never rebuilt from the chain. A wallet that loses it signs no ordinary key derived before the loss again, and moves those coins through E, or through the dated form after a break.
- **Small trees by default.** Every W key is a key tree. The default address holds h = 2: three ordinary one-time keys at positions 0 to 2, used in order, and a certificate key for the dated form (section 3.2.1) at position 3. Every address tree a wallet builds puts its certificate key at its last position. Keys inside scripts have none yet (`qop-wallet.md` section 8).
- **Deterministic signing.** The signer uses the smallest `ctr`, written big-endian, in 0..65535 whose digits sum to 2040. Two signatures on one message with different counters reveal two sets of chain values, which is as bad as two messages. A host rechecks it from the signature and `m`. Each counter succeeds with probability about 1/748, so no counter works for about e^-88 of messages, and W can't sign those.
- **Ordinary use.**
  - The device keeps one counter per key (its derivation path and height), signs positions in order, and refuses a second message at a position; the identical message returns the same bytes. It writes the counter and the message durably before any byte of a signature leaves. The record survives firmware updates and resets short of a seed restore, and is kept out of system backups and snapshots: a reinstall, or a record rolled back, counts as a restore.
  - One signing device holds the seed at a time. Once it is lost, several devices may be restored from the seed, and devices restored at about the same time take different device indices (qop-wallet.md section 1).
  - A wallet that can't tell when its record has been rolled back, such as a software wallet restored from a file or a virtual machine snapshot, checks its own node before each W signature. It signs at an address's next position only after the previous W spend from that address has confirmed or is in its node's mempool, and only if neither the chain nor its mempool shows a spend from the address that its record lacks; if one does, it treats the record as rolled back and acts as a restore. What this can't catch is a signature that left the wallet and is in neither the chain nor the mempool when it checks: one never broadcast, or one replaced or dropped. So such a wallet broadcasts each W transaction itself as it signs it, hands no W signature to another party before broadcast (as payjoin or a coinjoin would need), and keeps the hardware-wallet rule for those cases.
  - The coordinator writes the unsigned transaction durably before it asks for a W signature. If the host crashes after the device signs, it can ask again with the identical transaction and get the same bytes; a rebuilt transaction takes a new position.
  - A signed transaction that can never confirm, because a payer replaced the payment it spends, a reorg removed it or someone spent one of its inputs first, uses up its position, and the next spend takes the next one. A wallet prefers confirmed inputs so that positions aren't wasted, and once secp256k1 is in doubt a W transaction takes no input from an E-exposed address (below), which an attacker could spend first.
  - It spends all of an address's coins through W together, with one lead and followers. A coin that arrives later leaves through the next position. After an address's first W spend its tree nodes are public, so a coin left there is held at 2^128 classically and 2^64 with Grover with no deadline (Rationale, "Why 128 bits"), until it moves. A sweep too large for one TRUC (BIP 431) transaction takes one position per piece.
  - Positions run out. A default address has three, enough for a sweep and two late payments. After that its coins leave through E while secp256k1 is trusted and through the dated form after a break. Addresses expected to receive repeatedly use a larger h.
- **Restores from the seed.** A restored wallet signs with no ordinary key it derived before the restore, whatever its chain source shows. It moves the coins at its old addresses through E while secp256k1 is trusted, and through the dated form after that, to new addresses, and retires the old addresses (qop-wallet.md section 6). A source that hides spends or coins can leave coins unfound, which a later restore can still recover; the one thing a restore takes from its source is the current height, below.
  - The restore's height `H` is the highest height its signing device has validated from headers it checked itself (qop-wallet.md section 4, rule 9), taken once the device has checked its tip against the hour the owner states or its own clock, and once the host has brought it past every block in which the wallet sees activity of its own, a payment to or a spend from any of its addresses, epoch accounts included. If the epoch account of `H` and the device's index already shows activity, it belongs to an earlier restore: the wallet treats its addresses as restored ones and takes the next block the device validates as `H`. The restore's day `t0` is the day of `H`.
  - The new addresses come from the epoch account of `H` and the device's index (qop-wallet.md section 1). The first sweep there, the founding sweep, sets nLockTime to `H`, so a later restore finds the account from the sweep alone. The wallet signs with no W key there until its device has validated height `H + 145`, and until the founding sweep it signed has confirmed six deep with the same bytes, which the device checks from its own headers, and no other transaction that spends the wallet's coins pays that sweep's address. Any restore after the wallet has signed there has a later height, and so a different account, provided its tip is at most 144 blocks behind the true one ("Dated keys" below).
  - A restored wallet doesn't re-send coins it saw move recently without warning the user: a spend from before the loss may still confirm.
- **Dated keys.** The dated form needs no record of earlier signatures: a day key is chosen by the date. After a break, a wallet uses it to move the coins of a restored address, and of an address whose ordinary positions have run out.
  - Day `t` runs from height `B0 + 144·t`. The wallet signs with day `t`'s key only once its device's validated height is at least `B0 + 144·t + 6`, and only before it reaches `B0 + 144·(t + 1)`, the start of the next day. The device checks the headers itself (qop-wallet.md section 4, rule 9), so a host can't have it sign a day that hasn't come.
  - It signs over coins created at heights up to `B0 + 144·t − 100`, and sweeps every such coin at the address in that one transaction, with a lead and followers, to addresses with no history. Section 5 enforces the height bound, so a second signature from the key could spend only coins created at least 100 blocks before day `t`: once this sweep confirms, those it didn't take. Coins created in the last 100 blocks before day `t` wait for day `t + 1`. Coins that don't fit in one standard transaction wait for a later day's key, and until then are open to a second signature from day `t`'s.
  - Each day key signs one transaction; asked again for the identical message, it returns the same bytes. The device records the last day it signed for each address and signs only later days.
  - A restore signs only at days of `t0 + 2` or later, where `t0` is the day of its height `H` ("Restores from the seed" above). Every day key the lost device used was signed when its validated height had passed that day's start, so it is at or before the true day, which is at most `t0 + 1` when `H` is at most 144 blocks behind the true tip. The device refuses a tip whose timestamp is more than two hours before the hour the owner states, or before its own clock, which keeps it that close (Rationale, "Dated keys"). A signing device that can't take a stream of headers takes a chain proof of the newest headers instead (qop-wallet.md section 4, rule 9) and makes the same check against its last header.
  - The certificate and era keys sign fixed messages, determined by the seed, so signing them again after any restore gives the same bytes.
  - The first dated spend at an address builds one calendar and the binder, 2^15 keys, about 134 million compressions. At the ESP32-P4 rate in the cost model of Brian's calendar-slot draft for SHRINCS (bitcoindev, 16 December 2026), 1,707,229 compressions in about 4 s, that is about five minutes. It is an estimate from that model, not a measurement of ours. A device that can't do it in reasonable time builds them on a computer it trusts with the seed.
- **Script keys.** Keys inside scripts (OP_CHECKSIGQOP, `qop-scripts.md`), such as a channel's or a multisig cosigner's, can't move their coins alone, so a restored wallet may have to keep signing with them. They can also have signatures out that the chain never shows: a channel's commitments, and PSBTs passed between cosigners. So their positions are kept in a backup.
  - The device keeps their counters as under "Ordinary use".
  - It reserves positions in blocks of 64. Before the first position of a new block, it exports the block for the wallet backup; the coordinator writes it durably to every backup copy it keeps and acknowledges; only then does the device release the signature. Without the acknowledgement it refuses. A device may have the next block acknowledged ahead of time, so that urgent signing, such as a channel's force close, never waits on the backup.
  - A restore starts each such key at the first block start above both the highest block in the backup and the highest position on the chain plus 64. A restore from a copy not known to be current holds only if released, unconfirmed positions never ran more than 64 past the highest position confirmed at least six blocks deep, a limit the coordinator enforces by refusing further signatures, and only if its chain source shows every such confirmed spend of the key. This is the one restore that depends on its source; a current backup removes the dependence.
  - A channel restored from an older backup signs no new commitment, and it sweeps its funds at positions past the skip.
  - A coordinator caps how often a cosigner may be asked to sign. Every party to a coinjoin or payjoin, the receiver included, signs each attempt at a fresh position.
- **Fee bumps.** A W spend can't be re-signed with a higher fee, so every W spend leaves a way to pay for it from outside.
  - It carries a pay-to-anchor (P2A) output: 240 sat, or 0 sat as ephemeral dust when the spend pays no fee of its own. The child that spends the anchor takes its fee input from its own address at that address's next position; if the child is replaced by a better-paying one, the replacement takes the position after. A child through the spend's change, at that address's first position, is a single shot: it can't be re-signed, and TRUC lets it have no child of its own.
  - A spend that fits in 10,000 vB is a TRUC transaction, so a payee can't pin it with descendants: TRUC allows one child and lets a better-paying child replace it. A larger sweep is split into several TRUC transactions, none spending another's unconfirmed output, signed one after another as each confirms.
  - A single-coin spend may also sign W with 0x81 (ALL|ANYONECANPAY) and take extra inputs later, themselves signed 0x81 so a second bump keeps their messages, each from its own address at its next position. Their whole value goes to fee, since the outputs are fixed. A lead with followers can't use this route, since 0x04 commits to every input.
  - A pre-signed spend that pays others carries a P2A output, since its fee rate is unknown when it is signed.
  - Two routes need no relay policy at all: 0x81, and a child through change that nobody else can spend. Both are single shots, so a wallet signs them at a fee meant to confirm.
- **Keys shown by E.** An E spend carries P, recoverable from its signature, and the gate κ in its control block. With both, anyone who can compute discrete logarithms can spend through E. So an address is *E-exposed* once any E control block for it has left the device: on the chain, in a mempool, or in a PSBT handed to someone else, whether or not it confirmed, and with or without a signature. P alone opens nothing, but P still never leaves the device, as a second layer. E stays valid for every later coin at that address, and after a break a coin there can be taken through E. So:
  - A wallet never hands out an E-exposed address again, and sweeps a coin that arrives later at once while secp256k1 is trusted. After a break such a coin can be raced through E, and W doesn't help.
  - An address that receives repeatedly (donation, deposit) may sweep its coins through E with followers while secp256k1 is trusted, and is retired when it does. One that has to stay published, such as a donation address printed somewhere, spends only through W, so its P never appears.
  - If an E spend fails to confirm, the address is still E-exposed, and its coins leave as soon as they can.
  - The chain can't show a control block that was never broadcast, so the wallet keeps its own record of E-exposed addresses and never rebuilds it from the chain. It marks an address before it asks the device for E there, and clears the mark only when the device refuses without returning anything (`qop-wallet.md` section 4). A restore retires every earlier address anyway.
  - P2QOP keys don't sign messages. An E signature shows P, and a W signature off the chain is one the chain will never show.
  - A paying wallet that can see the chain may check whether an address has spent through E and warn before paying it.
- **Exported addresses.** No public derivation exists, so a host can't check an address the device exports. Users check each exported batch against a second device built from the same seed (`qop-wallet.md` section 2).
- **Broadcast W spends.** A wallet keeps every W transaction it has broadcast until it confirms, and rebroadcasts the same bytes if it drops out of mempools.
- **No P2QOP addresses before activation.** Until the rules have been enforced for 100 blocks, a version 3 output can be spent by any miner. Wallets don't show P2QOP receive addresses before then.

## Rationale

### The gate
- **What it closes.** Take an attacker who can compute discrete logarithms and has learned an address's P: through a leak, a cosigner, a buggy host or an extended public key. Once a W spend shows W's leaf hash, an E leaf of P alone would let that attacker spend through E, racing the W spend in the mempool and taking every later coin at the address. The gate puts a 16-byte secret κ, derived from the W seed, into E's leaf. Knowing P, the attacker still has to find κ: a 128-bit search, about 2^128 work classically and 2^64 with Grover (`analysis/proofs.md` section 10). Keeping P on the device becomes a second layer rather than the only one.
- **Against a hardened two-leaf P2MR tree.** A P2MR output with a `<P> OP_CHECKSIG` leaf and a hash-based leaf, whose P is hardened and never leaves the device, hides its keys as well as P2QOP does while P stays secret. Once P is known, that tree is open as soon as its hash-based leaf is spent; P2QOP's is not. P2MR can match the gate only with a secret salt node beside the Schnorr leaf, which makes its Schnorr spend 82.75 vB.
- **Prior art.** Ethan Heilman suggested on Delving Bitcoin in July 2025 (topic 1811, post 23) that a leaf require a secret preimage as well as a signature, a different one per leaf, so a reused public key can't be used to spend. The gate is that idea built into E's leaf and control block. We arrived at it independently, and Heilman published first.
- **Why the leaf holds g, not κ.** The challenge hashes the control block with κ replaced by `g`, so MuSig2 or FROST cosigners compute it without ever seeing κ, and recovering κ from `g` is a 128-bit preimage.
- **Why W's leaf enters through a 16-byte prefix.** E's control block keeps its 33 bytes, κ and 16 bytes of W's leaf hash, so E stays at 66.00 vB. A forger who wants a different W leaf in that place needs a second preimage of a 16-byte value, the level the 16-byte tree nodes already have, so the prefix lowers nothing. The owner can find two W leaves with the same prefix at about 2^64, the same as the tree nodes allow.
- **What it doesn't do.** An E spend shows κ with P, so after a break an E-exposed address is as open as before, and an E spend in flight can still be raced. W-only accounts cover the second. The gate costs two SHA-256 compressions per E check.
- **Tree form.** E beside a tapscript leaf, or any layout other than [E, W], uses the tree form, whose 32-byte nodes cost E 4 vB more, 70.00 vB.

### Key recovery and the challenge
- E recovers its key from the signature so the witness doesn't carry 33 bytes of public key, and so the key appears only when E signs. A plain `<P> OP_CHECKSIG` tapscript leaf in the same position costs 74.75 vB against E's 66.00.
- The challenge commits to the whole control block, with the gate replaced by its hash. A signature therefore can't be moved to a related key in another leaf of the same tree (starius and conduition, Delving Bitcoin topic 2603), and it commits to E's sibling, W's leaf hash. `analysis/proofs.md` section 2 reduces E's unforgeability to BIP 340's.
- Carrying P in the witness would let E join batch verification (below) at 34 bytes more, 74.50 vB against the plain tapscript leaf's 74.75. This document doesn't define that variant.

### The one-time key
- W is WOTS+C (Hülsing, Kudinov, Ronen and Yogev, SPHINCS+C; analysed for Bitcoin by Kudinov and Nick) with one fixed shape: 16 chains of 255 steps over 16-byte values, and a digit sum fixed at 2040 in place of checksum chains. The signer searches the counter for a message whose digits meet the sum, about 748 tries on average, and every verification takes exactly 2040 chain steps.
- **Why 128 bits.** Forging a signature from a key that has signed takes a second preimage of a 128-bit tweaked hash: about 2^128 work classically and 2^64 with Grover's algorithm. Grover's steps run in sequence and split poorly across machines; by Kudinov and Nick's count of the quantum machines needed to meet a deadline, breaking a W spend within an hour takes about 2^61 of them in parallel. Before signing, a key sits behind a 256-bit hash, and a signed key is exposed only while its spend waits to confirm. The exception is a tree after its first spend: its 16-byte nodes are public, so a coin that later sits at that address is held at 2^128 and 2^64 with no deadline, the level of a SHRINCS key that has signed. Section 8 has wallets move such coins promptly. The bounds and their assumptions are in `analysis/proofs.md` section 3.
- **What it rests on.** W assumes SHA-256, tweaked and cut to 16 bytes, resists second preimages and first preimages; `analysis/proofs.md` section 3 gives the bounds. Mining needs less of SHA-256, only that partial preimages take the expected work, but Bitcoin already relies on the stronger properties for txids, Merkle roots and BIP 340's tagged challenges.
- **When others ask for a second signature.** A one-time key must not sign twice, and others can ask it to: a coinjoin or payjoin attempt that fails and restarts, a fee bump, a cosigner re-requesting a PSBT, a second payment to an address already spent from (Murch raised these against an earlier one-time-key design on Delving Bitcoin, topic 2530). Each takes a fresh position (section 8): a retried protocol signs its new attempt at the next position, a fee bump pays through an anchor child or 0x81 rather than re-signing, and a late coin leaves as a follower, through E, or through the dated form. A default address has three ordinary positions, so a wallet gives addresses that join such protocols larger trees, and a coordinator caps how often a cosigner may be asked.
- **Prior art for the counter.** SHRINCS's draft already requires the signer to use the lowest valid WOTS+C counter, with the verifier agnostic. QOP makes rho a consensus-fixed hash as well, so the whole signature is determined.
- **Why rho is fixed.** `rho` is a hash of the seed and the chain ends, not a free salt, and the wallet uses the smallest counter. So a signature has no bits the signer can choose, and a host can check that (`analysis/proofs.md` section 9). In WOTS+C as specified in the SPHINCS+C paper, the salt is the signer's choice.
- **Why the seed hashes every sibling.** The seed tweaks every chain step, so two keys with the same seed are attacked together once they sign. In the default [E, W] the first sibling is E's leaf hash and unique, but in a layout like [E, [W, T]] with a shared script T, the first sibling is T's hash, which everyone using T shares. Hashing all siblings brings in E's leaf hash wherever it sits. A layout with no E leaf would share `ps` with every other user of its siblings, which section 8 rules out. The input is 32·depth or 32·depth + 4 bytes, never the 20 bytes of the tree seed of `qop-scripts.md`'s keys, so the two can't coincide.
- **Why 16-byte tree nodes.** The owner builds the whole tree, so an attacker chooses no value in it, and birthday attacks help no one but the owner. Every node hash is tweaked by `pt` (unique to the address), its level and its position, so a query can hit only one honest node, and the bound doesn't fall with h. Moving a signature to another position, or forging a node, needs a second preimage of a tweaked 128-bit hash, the same level as the key itself. The owner can find two keys or two messages that collide in 16 bytes at about 2^64. That lets the owner spend their own coin in two ways, and lets firmware that builds the tree choose between two keys at a position, one bit per collision at about 2^64 work on the device for each address (`analysis/proofs.md` section 9). Protocols must not rely on a one-time key binding its owner to one message. 32-byte nodes would close both, and the at-rest case of "Why 128 bits", for 8 vB more on a default W spend and 4 vB more per level.

### Followers
- **Why they are needed.** A one-time key signs once, so the only way to spend several coins at one P2QOP address through W in one transaction is one signature and followers.
- **Without them,** each coin would spend through its own tree position, with a full W signature each: for n coins at a default address, 126.25·n vB against 126.50 + 41.75·(n − 1) with followers. That is 252.50 against 168.25 for two coins, 631.25 against 293.50 for five, and 1,262.50 against 502.25 for ten. Each extra coin would also cost the node a full W check instead of none, and use up a position, so a default address, with three ordinary keys, could sweep at most three coins through W in its life.
- **How much traffic they touch.** In mainnet blocks 979,098 to 979,997, 21.5% of the 7.28 million non-coinbase inputs spent the same scriptPubKey as an earlier input of the same transaction, in 6.8% of transactions; 5,234 transactions spent 50 or more coins from one address (`analysis/reuse.py`, results in `analysis/reuse_979098_979997.json`). Had every input been a P2QOP spend through E, followers would have saved 24.25 vB each, 4.9% of the vsize those blocks would then have had. Against Taproot they save 15.75 vB each, but E costs 8.5 vB more than a Taproot input on every other input: an all-P2QOP chain on this traffic would take 3.4% more block space than an all-Taproot one, against 8.7% more without followers. Against the input types these blocks actually used, an all-P2QOP chain would take 17% less. For comparison, Blockstream Research's model of half-aggregating every signature within a transaction gives 3.9% of weight (https://github.com/BlockstreamResearch/cross-input-aggregation/blob/master/savings.org). Followers reach the same-address part of that saving without exposing a public key for aggregation, and without taking from an input the signature it may need for an adaptor signature. They don't help inputs from different addresses, or coinjoins.
- **Prior art.** billymcbip's OP_CC (Delving Bitcoin, December 2025) lets later tapscript inputs spending the same scriptPubKey rely on the first input's signature. Followers do the same with a hash type and a one-byte witness; we arrived at them independently, and OP_CC was published first.
- **Address reuse.** The objection raised against OP_CC applies here. Followers make n coins at one address cheaper to spend than n coins at n addresses: through E, 66.25 + 41.75·(n − 1) vB against 66.00·n. Taproot charges 57.50 per coin either way. So P2QOP adds a fee reason to receive more than once at an address, 24.25 vB per extra coin. A reused address is already linked on chain, and spending its coins together links nothing new. The measurement above shows reuse at 21.5% of inputs while today's output types give it no fee advantage at all, so fees aren't what drives it. The discount also applies once per address: a wallet retires an address after an E spend, so it rewards spending coins that already share an address together, not receiving to one again and again. For W, followers aren't a discount but the only alternative to spending one one-time key per coin. Wallets still give each payment a fresh address. Extending the discount to coins at different addresses would need their public keys for aggregation, which P2QOP keeps hidden.
- **No input index in the message.** A lead's message covers every input, and section 5 pins it to the lowest-indexed input of its program, with every other input of that program a follower. So it can't be moved to another input.
- **What the rule changes.** Every input's script check still depends only on that input, its spent output and the transaction, as in BIP 341. The rule runs once after all of them, reads only facts the checks produced, and can only make a transaction invalid. A signature cache and parallel script threads work as before, with the rule applied once per transaction on top. A per-input check, such as libbitcoinkernel's, passes a follower on its own; its caller applies the rule. PSBT finalizers and other tools that judge inputs one at a time need the same step.
- **Annexes.** The 0x04 message commits to every input's annex, so a lead's signer sees exactly what the transaction carries. Adding an annex to another input, even one with no signature such as a hash lock, makes the lead invalid, where under BIP 341 alone it would only change the wtxid. The result is an invalid transaction, never a different valid one, and annexes on version 3 inputs are non-standard. `sha_annexes` covers version 1 and version 3 inputs only; an annex on an input of a version defined later isn't covered.

### Verification cost
Measured on one Intel i3-N305 laptop in December 2026, with Bitcoin Core's script verifier unless stated, often under other load.
- **Per input** (`analysis/cost_bench.cpp`, results in `analysis/cost_bench_results.txt`): an E spend costs 1.05 to 1.08 BIP 340 verifications. A W spend costs 6.4 with the portable SHA-256 code, 5.3 with SSE4.1 and 1.2 with SHA-NI. Per weight unit, a block of W spends asks for one BIP 340 equivalent per 70 to 78 WU, against the one per 50 that BIP 342 allows, so W needs no budget.
- **Worst blocks** (`core-tests/feature_qop_worst.py`): whole blocks built to be as expensive per weight unit as each path allows, validated with one script thread. Each figure is the time per WU as a multiple of a block of BIP 342 checks at its budget. A dash marks a case not run on that code.

  | Path | SHA-NI | Portable SHA-256 |
  |---|---|---|
  | E | 0.20 | 0.22 |
  | E at depth 128 (measured before the gate capped E's tree form at 127) | 0.04 | — |
  | W | 0.15 | 0.69 |
  | W tree, h = 24 | 0.10 | — |
  | 0x04 lead with followers carrying annexes | 0.02 | — |

- **Linear hashing.** Computed per input instead of once, the transaction-wide message makes the work grow with the square of the input count. A block of 6,000 inputs with annexes measured 6.3 times an ordinary block of the same inputs that way, and 1.3 times with the message computed once (`core-tests/feature_qop_cost.py`).
- **Cache commitment.** A cache entry that leaves out any byte the check reads lets a witness checked once in the mempool be changed and then accepted from the cache.
- **Batch verification.** BIP 340 signatures can be checked in batches, as one multi-scalar multiplication over every R and P. E can't join a batch, since the node must compute each recovered key on its own to hash it into the leaf. With libsecp256k1's own code (`analysis/bench_keyrec.c`, results in `analysis/bench_keyrec_results.md`, median of three runs), one recovery costs 0.99 to 1.05 times one BIP 340 verification, and a batch saves, per signature, 1.26 times at 64 signatures, 1.55 at 256 and 1.78 at 4,096. Bitcoin Core verifies signatures one at a time today, so nothing is lost now; a node that batches later would check E inputs at the unbatched rate. A leaf that carries its key, as in P2MR, keeps batching at 74.75 vB per spend against E's 66.00.
- **Invalid W inputs.** A forged W witness costs its maker about 750 hashes, to meet the digit sum, and costs a node the chain walk before it fails, about 2,060 compressions or six BIP 340 verifications. That is the cost of an invalid tapscript with a few signature checks, and a peer that relays a consensus-invalid transaction is treated as it is today.

### Sizes
Single inputs, measured on regtest with the reference node unless marked. Each counts the input's 41 non-witness bytes and its whole witness.

| Spend | vB |
|---|---|
| E, default address | 66.00 |
| W, default address (key tree, h = 2) | 126.25 |
| W, key tree, 2 keys (h = 1) | 122.25 |
| W, key tree, 128 keys (h = 7) | 146.25 |
| W, key tree, 1,024 keys (h = 10) | 158.25 |
| W, key tree, 65,536 keys (h = 16) | 182.75 (computed) |
| W transaction-wide lead, default address | 126.50 |
| Follower | 41.75 |
| E, tree form at depth 1 (beside a tapscript leaf) | 70.00 (computed) |
| Plain tapscript `<P> OP_CHECKSIG` in the same tree | 74.75 |
| W, dated form, default address | 375.25 |

For comparison: a Taproot key-path input is 57.50 vB and a P2WPKH input 68.

### Dated keys
- **What they fix.** An ordinary W key is safe because the signing device records which positions have signed. A wallet restored from the seed has lost that record, and the chain can't fully replace it: a signature can leave the device in a transaction that never confirms, and a server can hide spends. Two signatures at one position typically let anyone forge a third in about 2^29 hashes. So a restored wallet signs no ordinary key it derived before (section 8). Before a break it moves the coins through E. After a break, the dated form lets it pick keys by the date, which needs no record: a day the lost device used is a day that has passed.
- **The choices.** A restored wallet with no record can pick a one-time key in four ways. It can remember, which is the record it no longer has. It can read the chain, which trusts a complete history and needs rules on confirmations and skipped positions (draft 1 of this document did this). It can pick at random from a space too large for collisions, as stateless hash-based signatures do: 5,777 bytes in SHRINCS's draft, and about 2,761 bytes for the smallest reported in December 2026, per spend. Or it can pick by the date, as here. Buldas, Laanoja and Truu's BLT scheme (NordSec 2017, IACR ePrint 2019/671) first tied each hash-based key to a time slot, with time from a time-stamping service, and RFC 10033 (section 5.8, September 2026) describes time windows for stateful hash-based signatures in general, with a lost device replaced by one that signs only from the next window. That RFC also names the scheme's weak point, a clock that can be moved backwards or forwards. Here the clock is the block height, which the device checks against proof of work. A post-quantum signature that is safe to reuse, such as FN-DSA (Falcon-512, a 666-byte signature and 897-byte key), would need no date at a similar size, but it adds a second signature family, on lattices, to a design that otherwise rests on hashes alone, and its floating-point signing is hard to do safely on signing devices.
- **What the date rests on.** A restore needs the current height to within 144 blocks, about a day. Its signing device checks the headers itself from a checkpoint in its firmware, so nobody can show it a block that doesn't exist without mining it. A host can still hold back the newest blocks, so the device asks the owner for the date and hour and refuses a tip whose timestamp is more than two hours before that hour began. Nodes don't accept a header more than two hours ahead of their clocks, so a tip that passes joined the chain no more than five hours before the end of the owner's hour, or four with a clock the device trusts. About 30 blocks arrive in five hours. 144 arrive with probability about 10^-50 at the expected rate, 3·10^-20 with hashrate twice what the difficulty expects, and 10^-7 at three times (`analysis/date_bound.py`). An honest tip fails the check only when no block has come for about two hours, about one try in 160,000, and the device asks again later.
- **Who checks the headers.** The device checking headers itself is taken from Brian's calendar-slot draft for SHRINCS (bitcoindev, 16 December 2026). Until this draft the device took heights from its host, and a host that lied could name a day that hadn't come. The device signed it and recorded it as its last day for that address, which locked the address's dated form until that day, as far off as the host chose, and left a signature from that day's key that a later restore could repeat when the day came. With the headers checked on the device, a host can only hold blocks back, and the owner's hour limits that. A device that talks only through QR codes can't take a year of headers, so it takes a chain proof: the newest headers, with the first one's height read from its coinbase, whose work adds up to 36 blocks at the highest difficulty the device has seen. A host that lies to it has to mine that work, 112 BTC in block rewards at today's subsidy. Near peak difficulty the proof is about 40 headers, under 4 KB of animated QR codes; if difficulty falls, it takes more headers, never a firmware update.
- **What's left.** A dated key can be signed twice only if a restore comes within a day or two of a dated spend by the lost device, the owner states a time about a day behind the true one, and the restore's sources hold back every newer block. The coins then exposed are those created before that day that the earlier spend didn't move, most often because it never confirmed. The same wrong time, with the first restore's transactions also hidden, could lead a second restore onto the epoch account of a first one at that exact height, with no consensus rule bounding the loss. A device that can't take a stream of headers checks a chain proof of the newest headers instead, so a host that lies to it has to mine them, the work of 36 blocks at the highest difficulty the device has seen. Lightning's requirement to watch the chain within a channel's delay is a stronger assumption of the same kind.
- **Why three signatures.** Building 2^28 day keys at address creation is out of reach, so the address commits to one certificate key, which vouches for a binder of era keys, each vouching for a calendar of day keys. The certificate and era keys sign messages fixed by the seed, so re-signing them after a restore repeats the same bytes. Only the day key signs a transaction, and only during its day. 2^14 eras of 2^14 days each last about 735,000 years at 144 blocks a day. One level would last 45 years at 250.75 vB; the second level costs 124.5 vB per dated spend and removes the limit for any practical purpose.
- **Why a horizon rule.** Section 5 lets a day key spend only coins created at least 100 blocks before its day began. The wallet rules already keep each day key to one transaction. The consensus rule bounds the loss if they fail anyway, as in the attack above: a forger with two signatures from one day key can only take coins created before that day, less the margin. Once the honest sweep has confirmed, that is only what it left behind: coins hidden from it, or too many for one transaction. The rule reads coin heights, as BIP 68 does, and restricts no output.
- **Why 100 blocks.** A dated spend's validity depends on where its coin sits in the chain. A reorganization that re-mines the coin above the bound makes the spend invalid for good, and every transaction built on it with it, so the loss falls on whoever was paid downstream. Coinbase outputs have the same property, and Bitcoin answers it with 100 blocks of maturity. The two bounds give dated spends the same answer. A dated spend can appear only at height `T` or above, and its coins only at `T − 100` or below, so in any chain where the spend is valid its coins are at least 100 blocks deep, as a coinbase output must be before it is spent, and invalidating the spend takes a reorganization more than 100 blocks deep. Without them, a reorganization of seven blocks would do. The lower bound on the spend's height changes nothing for a wallet, which signs day `t` only after six blocks of it.
- **What it costs.** Ordinary spends are unchanged, and the address is the same size. The certificate key takes the last ordinary position. A dated spend verifies three one-time signatures, about 6,180 compressions over about 1,330 witness bytes, fewer per byte than an ordinary W spend. A restore that uses it waits one to two days for its first spend, and the first dated spend at an address builds 2^15 keys.

### Witness version
- **Why a witness version and not a leaf in P2MR.** E's saving comes from the output: the program commits to E's leaf through a tree whose sibling is W, and E recovers its key from the signature. A hash-based leaf inside P2MR keeps a secp256k1 leaf that carries its key, 74.75 vB per spend against E's 66.00, and followers need a rule keyed by program, which P2MR doesn't have. E and W spends carry no script item, and a follower has no control block, where BIP 360 requires both; adding them to version 2 after BIP 360 activated would loosen its rules, which is a hard fork.
- **Which number.** Version 3 is a placeholder. BIP 360 and BIP 460 both propose version 2, and a curve-upgrade draft posted to the bitcoindev list on 11 December 2026 also proposes version 3. Nothing here depends on the number.

### Leaf version 0x50
The low bit of `c[0]` is 1 for every leaf version, so `c[0]` is never 0x50, and leaf version 0x50, which BIP 341 excludes because its even-parity control byte would read as an annex, is an ordinary unknown version here.

## Backward compatibility
- This is a soft fork. Unupgraded nodes see version 3 outputs as anyone-can-spend, accept blocks that spend them under the new rules, and follow the upgraded chain. A stock v32.1 node next to the reference node behaves this way on regtest (`core-tests/feature_qop_net.py`).
- Wallets that implement BIP 350 can already pay version 3 addresses.
- **Existing version 3 outputs.** At height 979,925 the UTXO set held two version 3 outputs. One has a 32-byte program: 20,000 sat in `f0da93ef…40df8:0`, created at height 956,835. At activation it becomes a P2QOP output, which in practice nobody can spend. The other has a 20-byte program, so it stays unencumbered. Taproot locked pre-existing version 1 outputs the same way.

## Deployment
The activation mechanism is not specified here. We propose activating this document and `qop-scripts.md` together. The opcode could come later, since nothing in this document depends on it. The dated form and hash type 0x04 can't: their witnesses fail under the rules without them, so adding them later would make invalid spends valid, a hard fork, unless a hook were left open for them, and an open hook under a leaf that holds coins would let anyone spend those coins until then. Without the dated form a wallet restored after a break has no key it can sign safely, and without 0x04 every coin at a W address takes its own one-time key. The reference implementation keeps a switch for each, so that each can be tested alone, and activates them at fixed heights on test networks (`-testactivationheight=qop@N`, `-testactivationheight=qopscripts@N`).

## Reference implementation
- Bitcoin Core: branch `qop` of https://github.com/AvilaLabs/bitcoin, based on v32.1. The first commit implements this document; the second adds `qop-scripts.md`.
- `reference/python/`: the consensus reference, used to generate the vectors. Its tapscript interpreter runs only the opcodes the vectors use and has no OP_CODESEPARATOR.
- `reference/rust/`: a second verifier, written from this text. `reference/rust/AMBIGUITIES.md` lists where an earlier draft of this text left it a choice, and the reading it took.

## Test vectors
Both files hold `B0`, the activation height the vectors assume (1000), and a list of entries. `vectors/vectors.json` holds 146 entries for this document; `vectors/vectors_scripts.json` holds 26 more for `qop-scripts.md`, checked with both deployments active. Each entry has:
- `name`;
- `tx`, the serialized transaction with witnesses;
- `spent_outputs`, the amount, scriptPubKey and creation height of every input;
- `expected`: `valid` for the whole transaction, then one status per input (`ok`, `follower`, `skipped (not v3)` or `fail: <reason>`), then `tx_rule`, the result of the section 5 rule, which is `ok` when an input has failed, since the rule is then not evaluated.

`valid` and the category of each status (the word before any colon) are normative. The reason text is the reference's wording.
- Inputs that don't spend a version 3, 32-byte program are skipped by all three implementations, though they still contribute to `sha_annexes`. One of them carries an empty placeholder witness, so `valid` covers the P2QOP rules only. The version 1 key-path signature in the annex-scan case is a real BIP 340 signature.
- The cases cover every leaf version, both signature forms and the defined hash types, key trees up to h = 24, transaction-wide groups in valid and invalid orders, annexes (including one added after signing), a changed `nLockTime` under a transaction-wide signature, unknown leaf versions with followers, E in pair form and in tree form with a right and a wrong gate, every E control block length that fails, a W tree built without the `QOP/sib` step, the single form now failing, the certificate position refused as an ordinary key and an ordinary key refused as the certificate, dated spends with coins at T − 1, T and above for both a lead and its followers, wrong day and era indexes, swapped certificate and era signatures, wrong `dpath` and `epath` lengths, and control blocks at the deepest valid depth and one past it (127 for E's tree form, 128 for the other leaf versions). Two show that 0xbb in a 0xc0 leaf succeeds unconditionally under this document alone; `vectors_scripts.json` records the same two transactions as invalid once OP_CHECKSIGQOP is active.
- The Python reference, the Rust verifier and the Bitcoin Core branch (`qop_tests`) each pass all 146 with this document alone. With both deployments active they pass all 26 of `vectors/vectors_scripts.json` and every entry of `vectors/vectors.json` except the two named "(part 1 only)", whose 0xbb is OP_SUCCESS187 under this document alone and OP_CHECKSIGQOP with both. Every other entry gives the same result either way.
- `vectors/group_vectors.json` and `vectors/frost_vectors.json` add E spends signed by MuSig2 and FROST groups, and `vectors/host_vectors.json` covers the host check, all from `qop-wallet.md`.

## Copyright
This document is licensed under the 2-clause BSD license.
