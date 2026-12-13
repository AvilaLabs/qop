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

This document specifies P2QOP, an output type on witness version 3 whose program commits to two keys: a secp256k1 Schnorr key (E) and a hash-based one-time key (W). E's public key is recovered from its signature, so neither key is on chain until it signs, and a spend through one shows only a hash of the other. An E spend is 66.00 vB, and a W spend from a default address of four one-time keys 126.25 vB. A new signature-hash type, 0x04, signs one message covering the whole transaction, so each further coin at the same address is spent with a one-byte witness, 41.75 vB per input.

## Motivation

A Taproot output shows its public key from the moment it is created. Anyone who can compute discrete logarithms on secp256k1, with a quantum computer or through a classical advance, can take it at leisure. Hiding keys behind a hash, as BIP 360 does, closes that, but an elliptic curve key still appears while its spend waits in the mempool, and a key that has leaked off the chain, through an extended public key, a cosigner or a service, is exposed regardless.

P2QOP keeps secp256k1 for everyday spends and gives every coin a second path that doesn't depend on it. E's key comes only from hardened derivation and never leaves the signing device. W's key is a hash, and a W spend carries nothing that helps anyone sign through E. If secp256k1 fails, wallets stop using E and coins leave through W. The exception is a coin that arrives at an address after that address has spent through E, which the wallet requirements keep from happening (section 8, "Keys shown by E"). Nothing at the consensus level has a deadline, a freeze or a trigger.

The structure is useful before any break:
- **Consolidation.** In mainnet blocks 979,098 to 979,997, 21.5% of inputs spent from the same address as an earlier input in the same transaction. Each would be a 41.75 vB follower, 24.25 vB less than an E input (Rationale, "Followers").
- **Signing devices.** A W signature is fully determined by the key and the message, so firmware can't hide data in it, and the coordinating host can check that from public data (`qop-wallet.md` section 4).
- **Long-held coins.** A coin's recovery path doesn't depend on secp256k1 staying as strong as it is today.

## Specification

P2QOP adds one output type on witness version 3. It has three leaf versions: E, a secp256k1 Schnorr leaf whose key is recovered from the signature (0xe2); W, a 128-bit hash-based one-time key of the Winternitz family (0xe4); and ordinary tapscript (0xc0). Everything not stated here follows BIP 341 and BIP 342.

A separate document, `qop-scripts.md`, defines OP_CHECKSIGQOP, a hash-based signature check for tapscript, as a later soft fork that requires this one. Nothing here depends on it.

### Notation

- `H_X(x)` is BIP 340's tagged hash with tag string "X": SHA256(SHA256("X") || SHA256("X") || x). The tags used are "TapLeaf" and "TapBranch" (as in BIP 341) and "QOP/challenge", "QOP/seed", "QOP/digits", "QOP/salt", "QOP/key", "QOP/leaf", "QOP/node", "QOP/tree" and "QOP/txwide".
- `||` is concatenation, and `x[a:b]` is bytes a to b − 1 of x.
- `ser(x)` is compact_size(len(x)) || x.
- `byte(x)` is one byte. `be16(x)` and `be32(x)` are unsigned big-endian and `le32(x)` little-endian. `int(x)` reads a byte string as an unsigned big-endian integer, as in BIP 340.
- G, n and p are secp256k1's generator, group order and field size. A point's 33-byte compressed encoding is as in SEC 1.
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
   - Fail unless `len(c) = 1 + 32·depth` with 0 ≤ depth ≤ 128, and the low bit of `c[0]` is 1.
   - The leaf version is `v = c[0] & 0xfe`. So control blocks start with 0xe3 for E, 0xe5 for W and 0xc1 for tapscript.
4. **Leaf.**
   - For 0xe2 and 0xe4, run the check of section 3.1 or 3.2 on the remaining items. It fails or gives `content`.
   - For 0xc0, `content` is the last remaining item, the script.
   - For any other version, `content` is the last remaining item, and the items below it are not constrained.
5. **Commitment.** `k = H_TapLeaf(v || ser(content))`. For each 32-byte node `x` of `c[1:]` in order, `k = H_TapBranch(min(k, x) || max(k, x))`. Fail unless `k = q`.
6. **Execution.**
   - For 0xe2 and 0xe4, the input succeeds.
   - For 0xc0, the script runs as in section 3.3.
   - For any other version, the input succeeds. This keeps room for new leaf versions.

### 3. Leaf versions

A 64-byte E signature or a 266-byte W signature has hash type 0x00. A 65-byte E signature or a 267-byte W signature has its last byte as the hash type, which must not be 0x00. Hash type 0x04 therefore always uses the longer form.

#### 3.1 0xe2, Schnorr with key recovery (E)
- **Stack:** exactly one item, the signature `sig`, of 64 or 65 bytes.
- **Message `m`.**
  - Hash type 0x04: the transaction-wide message (section 4).
  - Any other hash type: BIP 341's signature message for a key-path spend (ext_flag 0). BIP 341's hash-type rules apply: an undefined hash type fails, and so does SIGHASH_SINGLE without a matching output.
- **Recovery.**
  - `R_x = sig[0:32]`. Fail unless `int(R_x) < p` and it is the x-coordinate of a curve point. `R` is that point with even y.
  - `s = int(sig[32:64])`. Fail if `s ≥ n`.
  - `e = int(H_QOP/challenge(R_x || ser(c) || m)) mod n`, where `c` is the whole control block, first byte included. Fail if `e = 0`.
  - `P = e⁻¹·(s·G − R)`. Fail if `P` is the point at infinity.
- **content** = the 33-byte compressed encoding of `P`.

#### 3.2 0xe4, one-time key (W)
- **Stack.**
  - Single form: one item, `sig`.
  - Tree form: two items, `sig` then `path`, where `path = be32(j) || N_1 || … || N_h` with 1 ≤ h ≤ 24, each `N_l` 16 bytes, and j < 2^h. So `len(path) = 4 + 16h`.
  - Fail on any other count or length. A 4-byte `path` (h = 0), h > 24 and j ≥ 2^h fail.
- **Signature.** `sig` is 266 or 267 bytes. Within the first 266:
  - `rho = sig[0:8]`;
  - `ctr = sig[8:10]`, used as the raw two bytes;
  - `σ_i = sig[10 + 16i : 26 + 16i]` for i = 0..15.
- **Public seed.** Fail if depth = 0. Let `pt = H_QOP/seed(c[1:])[0:16]`, a hash of the whole sibling list. In the single form `ps = pt`. In the tree form `ps = H_QOP/seed(c[1:] || be32(j))[0:16]`, a different seed for every key.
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
  - Single form: `K`.
  - Tree form:
    - `r = H_QOP/leaf(pt || be32(j) || K)[0:16]`.
    - For l = 1..h: let `b = (j >> (l − 1)) & 1`, and set `r = H_QOP/node(pt || byte(l) || be32(j >> l) || left || right)[0:16]`, where `(left, right) = (r, N_l)` if b = 0 and `(N_l, r)` if b = 1.
    - content = `H_QOP/tree(pt || byte(h) || r)`, all 32 bytes.
- **Cost.** The digits sum to 2040, so the chains always take 16 × 255 − 2040 = 2040 steps of `F`, one SHA-256 compression each: about 2,060 compressions per signature with the tagged hashes, whether it is valid or not.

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
- A *fact* is recorded for an input when its E or W check with hash type 0x04 succeeds and the whole input succeeds, commitment included. It is keyed by the program `q` the input spent and holds the input's index.
- After every input has passed, a transaction is invalid unless all of the following hold:
  1. Each program has at most one fact. Two inputs with identical lead witnesses for one program are two facts, and fail.
  2. Every follower's program has a fact.
  3. That fact's input index is lower than the follower's.
- So the signature sits in the lowest-indexed input of its program, and a follower costs no signature check.
- Tools that check inputs one at a time, such as PSBT finalizers, apply this rule too: a follower passes on its own and is valid only with its lead.

### 6. Resource limits
- E and W inputs have no validation-weight budget. Tapscript leaves keep BIP 342's.
- A node computes the transaction-wide message at most once per transaction, and checks the rule of section 5 in time linear in the number of inputs, for example by sorting the facts by program.
- A node may cache successful E and W checks as it caches BIP 340 checks. The cache entry commits to every byte the check reads: the leaf version, `m`, the program, the signature, the tree path if there is one, and the control block.

### 7. Policy (not consensus)
- Spends of the three leaf versions, and followers, are standard.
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
- **One signature per W key.** Every rule here serves one: a W key signs one message, ever. Any signature that leaves the device counts as used, whether or not it is broadcast. The chain shows every W signature that confirms, so in ordinary use the chain is the record of which keys have signed. The rules keep the gap between signing and confirming small enough that the seed alone is enough to restore.
- **Small trees by default.** Every W key a wallet uses is a key tree. The default address holds h = 2, four one-time keys, used in order. The single form (`path` empty) stays valid in consensus, for wallets that keep the backup described under off-chain signing.
- **Deterministic signing.** The signer uses the smallest `ctr`, written big-endian, in 0..65535 whose digits sum to 2040. Two signatures on one message with different counters reveal two sets of chain values, which is as bad as two messages. A host rechecks it from the signature and `m`. Each counter succeeds with probability about 1/741, so no counter works for about e^-88 of messages, and W can't sign those.
- **Ordinary use: one signature outstanding per address.** A wallet that broadcasts every W transaction as soon as it signs it keeps to the following, and needs nothing but the seed to restore.
  - It signs at an address's next position only after a transaction carrying the previous position's signature has 6 confirmations. It tracks this by position, read from the `path` in the confirmed witness, not by txid, since a 0x81 spend can gain inputs and change its txid.
  - Each position signs one transaction, which is broadcast and never replaced by the wallet. A key that may sign a replacement, such as one paying for a fee bump that may itself be bumped, is an off-chain key.
  - Before signing, it checks that nothing at the target position or above appears on the chain or in its mempool.
  - One signing device holds the seed at a time, and its record of positions is never rolled back: it is kept out of system backups and snapshots, and a reinstall counts as a restore.
  - It signs only over coins with at least 6 confirmations, or over its own unconfirmed outputs whose unconfirmed ancestors are all its own W transactions. A W signature covers the outpoints it spends. A payer's unconfirmed payment can be replaced, and a deep reorg can swap a funding transaction; either would leave a signed message that can never confirm.
  - It spends all of an address's confirmed coins through W together, with one lead and followers. A coin that arrives later is a late payment and leaves through the next position. A sweep too large for one TRUC (BIP 431) transaction takes one position per piece, each after the last confirms.
  - So at any moment at most one W signature per address is out and not visible: the others are on the chain at lower positions or in mempools.
- **Restores from the seed.** For each address the wallet finds the highest position `p` that has signed, on the chain or in its mempool (−1 if none; a freshly synced node's mempool may show nothing, so in practice this is the chain), and resumes at `p + 2`, skipping the one position that may have a signature out.
  - The first W transaction at an address after a restore pays a fee meant to confirm within a few blocks and carries an anchor. The skip holds if the wallet isn't lost again before that transaction confirms, and if no reorg of 6 blocks or more removes a W transaction.
  - A restored wallet doesn't re-send coins it saw move recently without warning the user: a spend from before the loss may still confirm, and the new one would then never confirm.
  - Positions run out. With four, an address takes a sweep, a late payment and a restore. When `p + 2` is past the last position, W is unavailable at that address, and its coins leave through E while secp256k1 is trusted. Addresses expected to receive repeatedly, or to hold more coins than one TRUC transaction can sweep, use a larger h.
  - A position whose transaction can never confirm, because its inputs were spent by another transaction, ends W at that address: the next position needs a confirmed one before it. Later coins at the address leave through E while secp256k1 is trusted.
- **Off-chain signing.** Keys that sign transactions which may never be broadcast, or are rebuilt and signed again, can have several signatures out that the chain will never show: a channel's commitments (with `qop-scripts.md`), pre-signed spends (an inheritance, a vault, a swap refund), coinjoin and payjoin rounds, and PSBTs passed between cosigners. These keys use larger trees and a backup.
  - The device keeps one counter per key (its derivation path and height), never per wallet or descriptor, and writes it durably before any byte of a signature leaves. The record survives firmware updates and resets short of a seed restore.
  - It reserves positions in blocks of 64. Before the first position of a new block, it exports the block for the wallet backup; the coordinator writes it durably to every backup copy it keeps and acknowledges; only then does the device release the signature. Without the acknowledgement it refuses.
  - A restore starts each such key at the first block start above both the highest block in the backup and the highest position on the chain plus 64. A restore from a copy not known to be current treats the key as restored from the seed alone, which holds only if released, unconfirmed positions never ran more than 64 past the highest on the chain, a limit the coordinator enforces by refusing further signatures.
  - A channel restored from an older backup signs no new commitment, and it sweeps its funds at positions past the skip.
  - A coordinator caps how often a cosigner may be asked to sign, and every party to a coinjoin or payjoin, the receiver included, signs each attempt at a fresh position.
- **Fee bumps.** A W spend can't be re-signed with a higher fee, so every W spend leaves a way to pay for it from outside.
  - It carries a pay-to-anchor (P2A) output: 240 sat, or 0 sat as ephemeral dust when the spend pays no fee of its own. The child that spends the anchor takes its fee input from an off-chain key, since the child may itself be replaced by a better-paying one. A child through the spend's change, at that address's first position, is a single shot: it can't be re-signed, and TRUC lets it have no child of its own.
  - A spend that fits in 10,000 vB is a TRUC transaction, so a payee can't pin it with descendants: TRUC allows one child and lets a better-paying child replace it. A larger sweep is split into several TRUC transactions, none spending another's unconfirmed output, signed one after another as each confirms.
  - A single-coin spend may also sign W with 0x81 (ALL|ANYONECANPAY) and take extra inputs later, themselves signed 0x81 so a second bump keeps their messages, each from its own address at its next position. Their whole value goes to fee, since the outputs are fixed. A lead with followers can't use this route, since 0x04 commits to every input.
  - A pre-signed spend that pays others carries a P2A output, since its fee rate is unknown when it is signed.
  - Two routes need no relay policy at all: 0x81, and a child through change that nobody else can spend. Both are single shots, so a wallet signs them at a fee meant to confirm.
- **Keys shown by E.** An E spend puts P on the chain, and E stays valid for every later coin at that address. After a break, a coin that arrives there can be taken through E. So:
  - A wallet never hands out an address again once it has spent through E, and sweeps a coin that arrives later at once: through E while secp256k1 is trusted, through W after.
  - An address that receives repeatedly (donation, deposit) may sweep its coins through E with followers while secp256k1 is trusted, and is retired when it does. One that has to stay published, such as a donation address printed somewhere, spends only through W, so its P never appears.
  - A paying wallet that can see the chain may check whether an address has spent through E and warn before paying it.
- **Broadcast W spends.** A wallet keeps every W transaction it has broadcast until it confirms, and rebroadcasts the same bytes if it drops out of mempools.
- **No P2QOP addresses before activation.** Until the rules have been enforced for 100 blocks, a version 3 output can be spent by any miner. Wallets don't show P2QOP receive addresses before then.

## Rationale

### Key recovery and the challenge
- E recovers its key from the signature so the witness doesn't carry 33 bytes of public key, and so the key appears only when E signs. A plain `<P> OP_CHECKSIG` tapscript leaf in the same position costs 74.75 vB against E's 66.00.
- The challenge commits to the whole control block. A signature therefore can't be moved to a related key in another leaf of the same tree (starius and conduition, Delving Bitcoin topic 2603), and it commits to E's sibling, W's leaf hash. `analysis/proofs.md` section 2 reduces E's unforgeability to BIP 340's.
- Carrying P in the witness would let E join batch verification (below) at 33 bytes more, the size of the plain tapscript leaf. This document doesn't define that variant.

### The one-time key
- W is WOTS+C (Hülsing, Kudinov, Ronen and Yogev, SPHINCS+C; analysed for Bitcoin by Kudinov and Nick) with one fixed shape: 16 chains of 255 steps over 16-byte values, and a digit sum fixed at 2040 in place of checksum chains. The signer searches the counter for a message whose digits meet the sum, about 741 tries on average, and every verification takes exactly 2040 chain steps.
- **Why 128 bits.** Forging a signature from a key that hasn't signed takes a second preimage of a 128-bit tweaked hash: about 2^128 work classically and 2^64 with Grover's algorithm. Grover's steps run in sequence and split poorly across machines; by Kudinov and Nick's count of the quantum machines needed to meet a deadline, breaking a W spend within an hour takes about 2^61 of them in parallel. A W key is exposed only while its spend waits to confirm, and before signing it sits behind a 256-bit hash. The bounds and their assumptions are in `analysis/proofs.md` section 3.
- **Why rho is fixed.** `rho` is a hash of the seed and the chain ends, not a free salt, and the wallet uses the smallest counter. So a signature has no bits the signer can choose, and a host can check that (`analysis/proofs.md` section 9). In WOTS+C as specified in the SPHINCS+C paper, the salt is the signer's choice.
- **Why the seed hashes every sibling.** The seed tweaks every chain step, so two keys with the same seed are attacked together once they sign. In the default [E, W] the first sibling is E's leaf hash and unique, but in a layout like [E, [W, T]] with a shared script T, the first sibling is T's hash, which everyone using T shares. Hashing all siblings brings in E's leaf hash wherever it sits. The input is 32·depth or 32·depth + 4 bytes, never the 20 bytes of the tree seed of `qop-scripts.md`'s keys, so the two can't coincide.
- **Why 16-byte tree nodes.** The owner builds the whole tree, so an attacker chooses no value in it, and birthday attacks help no one but the owner. Every node hash is tweaked by `pt` (unique to the address), its level and its position, so a query can hit only one honest node, and the bound doesn't fall with h. Moving a signature to another position, or forging a node, needs a second preimage of a tweaked 128-bit hash, the same level as the key itself. The owner can find two keys or two messages that collide in 16 bytes at about 2^64, which only lets the owner spend their own coin in two ways; protocols must not rely on a one-time key binding its owner to one message.

### Followers
- **Why they are needed.** A one-time key signs once, so the only way to spend several coins at one P2QOP address through W in one transaction is one signature and followers.
- **Without them,** each coin would spend through its own tree position, with a full W signature each: for n coins at a default address, 126.25·n vB against 126.50 + 41.75·(n − 1) with followers. That is 252.50 against 168.25 for two coins, 631.25 against 293.50 for five, and 1,262.50 against 502.25 for ten. Each extra coin would also cost the node a full W check instead of none, and use up a position, so a four-key address could sweep at most four coins in its life. And the restore rule of section 8 depends on at most one W signature per address being out of sight; a sweep that put n positions into one unconfirmed transaction would need a restore to skip n, which no seed can know.
- **How much traffic they touch.** In mainnet blocks 979,098 to 979,997, 21.5% of the 7.28 million non-coinbase inputs spent the same scriptPubKey as an earlier input of the same transaction, in 6.8% of transactions; 5,234 transactions spent 50 or more coins from one address (`analysis/reuse.py`, results in `analysis/reuse_979098_979997.json`). Had all of them been P2QOP spends through E, followers would have saved 24.25 vB each, about 4.3% of the total block vsize; against Taproot key-path inputs the saving is 15.75 vB each, about 2.8%. For comparison, Blockstream Research's model of half-aggregating every signature within a transaction gives 3.9% of weight (https://github.com/BlockstreamResearch/cross-input-aggregation/blob/master/savings.org). Followers reach the same-address part of that saving without exposing a public key for aggregation, and without taking from an input the signature it may need for an adaptor signature. They don't help inputs from different addresses, or coinjoins.
- **Address reuse.** Followers make n coins at one address cheaper to spend than n coins at n addresses: through E, 66.00 + 41.75·(n − 1) vB against 66.00·n. Taproot charges 57.50 per coin either way. So P2QOP adds a fee reason to receive more than once at an address, 24.25 vB per extra coin. A reused address is already linked on chain, and spending its coins together links nothing new. The measurement above shows reuse at 21.5% of inputs while today's output types give it no fee advantage at all, so fees aren't what drives it. Wallets still give each payment a fresh address. Extending the discount to coins at different addresses would need their public keys for aggregation, which P2QOP keeps hidden.
- **No input index in the message.** A lead's message covers every input, and section 5 pins it to the lowest-indexed input of its program, with every other input of that program a follower. So it can't be moved to another input.
- **What the rule changes.** Every input's script check still depends only on that input, its spent output and the transaction, as in BIP 341. The rule runs once after all of them, reads only facts the checks produced, and can only make a transaction invalid. A signature cache, a per-input check in libbitcoinkernel and parallel script threads all work as before, with the rule applied once per transaction on top.
- **Annexes.** The 0x04 message commits to every input's annex, so a lead's signer sees exactly what the transaction carries. Adding an annex to another input, even one with no signature such as a hash lock, makes the lead invalid, where under BIP 341 alone it would only change the wtxid. The result is an invalid transaction, never a different valid one, and annexes on version 3 inputs are non-standard.

### Verification cost
Measured on one Intel i3-N305 laptop in December 2026, with Bitcoin Core's script verifier unless stated, often under other load.
- **Per input** (`analysis/cost_bench.cpp`, results in `analysis/cost_bench_results.txt`): an E spend costs 1.05 to 1.08 BIP 340 verifications. A W spend costs 6.4 with the portable SHA-256 code, 5.3 with SSE4.1 and 1.2 with SHA-NI. Per weight unit, a block of W spends asks for one BIP 340 equivalent per 70 to 78 WU, against the one per 50 that BIP 342 allows, so W needs no budget.
- **Worst blocks** (`core-tests/feature_qop_worst.py`): whole blocks built to be as expensive per weight unit as each path allows, validated with one script thread. Each figure is the time per WU as a multiple of a block of BIP 342 checks at its budget. A dash marks a case not run on that code.

  | Path | SHA-NI | Portable SHA-256 |
  |---|---|---|
  | E | 0.20 | 0.22 |
  | E at depth 128 | 0.04 | — |
  | W | 0.15 | 0.69 |
  | W tree, h = 24 | 0.10 | — |
  | 0x04 lead with followers carrying annexes | 0.02 | — |

- **Linear hashing.** Computed per input instead of once, the transaction-wide message makes the work grow with the square of the input count. A block of 6,000 inputs with annexes measured 6.3 times an ordinary block of the same inputs that way, and 1.3 times with the message computed once (`core-tests/feature_qop_cost.py`).
- **Cache commitment.** A cache entry that leaves out any byte the check reads lets a witness checked once in the mempool be changed and then accepted from the cache.
- **Batch verification.** BIP 340 signatures can be checked in batches, as one multi-scalar multiplication over every R and P. E can't join a batch, since the node must compute each recovered key on its own to hash it into the leaf. With libsecp256k1's own code (`analysis/bench_keyrec.c`, results in `analysis/bench_keyrec_results.md`, median of three runs), one recovery costs 0.99 to 1.05 times one BIP 340 verification, and a batch saves, per signature, 1.26 times at 64 signatures, 1.55 at 256 and 1.78 at 4,096. Bitcoin Core verifies signatures one at a time today, so nothing is lost now; a node that batches later would check E inputs at the unbatched rate.

### Sizes
Single inputs, measured on regtest with the reference node unless marked. Each counts the input's 41 non-witness bytes and its whole witness.

| Spend | vB |
|---|---|
| E, default address | 66.00 |
| W, default address (key tree, h = 2) | 126.25 |
| W, single form | 117.00 |
| W, key tree, 2 keys (h = 1) | 122.25 |
| W, key tree, 128 keys (h = 7) | 146.25 |
| W, key tree, 1,024 keys (h = 10) | 158.25 |
| W, key tree, 65,536 keys (h = 16) | 182.75 (computed) |
| W transaction-wide lead, default address / single form | 126.50 / 117.25 |
| Follower | 41.75 |
| Plain tapscript `<P> OP_CHECKSIG` in the same tree | 74.75 |

For comparison: a Taproot key-path input is 57.50 vB and a P2WPKH input 68.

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
The activation mechanism is not specified here. The reference implementation activates at a fixed height on test networks (`-testactivationheight=qop@N`).

## Reference implementation
- Bitcoin Core: branch `qop` of https://github.com/AvilaLabs/bitcoin, based on v32.1. The first commit implements this document; the second adds `qop-scripts.md`.
- `reference/python/`: the consensus reference, used to generate the vectors.
- `reference/rust/`: a second verifier, written from this text. `reference/rust/AMBIGUITIES.md` lists where an earlier draft of this text left it a choice, and how each was settled.

## Test vectors
`vectors/vectors.json` holds 77 transactions for this document; `vectors/vectors_scripts.json` holds 26 more for `qop-scripts.md`, checked with both deployments active. Each entry has:
- `name`;
- `tx`, the serialized transaction with witnesses;
- `spent_outputs`, the amount and scriptPubKey of every input;
- `expected`: `valid` for the whole transaction, then one status per input (`ok`, `follower`, `skipped (not v3)` or `fail: <reason>`), then `tx_rule`, the result of the section 5 rule.

`valid` and the category of each status (the word before any colon) are normative. The reason text is the reference's wording.
- Inputs that don't spend a version 3, 32-byte program are skipped by all three implementations, though they still contribute to `sha_annexes`. One of them carries an empty placeholder witness, so `valid` covers the P2QOP rules only. The version 1 key-path signature in the annex-scan case is a real BIP 340 signature.
- The cases cover every leaf version, both signature forms and the defined hash types, key trees up to h = 24, transaction-wide groups in valid and invalid orders, annexes, and control blocks at depths 0, 128 and 129. Two show that 0xbb in a 0xc0 leaf succeeds unconditionally under this document alone; `vectors_scripts.json` records the same two transactions as invalid once OP_CHECKSIGQOP is active.
- The Python reference, the Rust verifier and the Bitcoin Core branch (`qop_tests`) each pass all 77 with this document alone and all 103 entries with both deployments active. Every vector that doesn't use 0xbb gives the same result either way.
- `vectors/group_vectors.json` and `vectors/frost_vectors.json` add E spends signed by MuSig2 and FROST groups, and `vectors/host_vectors.json` covers the host check, all from `qop-wallet.md`.

## Copyright
This document is licensed under the 2-clause BSD license.
