```
  BIP: ?
  Layer: Applications
  Title: P2QOP wallets: derivation, descriptors and PSBT
  Authors: Connor Avila <Connoravila@gmail.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Requires: the P2QOP BIP (`qop.md`)
```

## Abstract

This document specifies how wallets derive P2QOP addresses from a BIP 32 seed, describe them with output descriptors, carry them through PSBT, sign through either leaf, check a signing device's responses, and recover from the seed alone. It also gives the signing rules for MuSig2 and FROST group keys in the Schnorr leaf.

## Motivation
P2QOP's security depends on wallet behaviour that consensus can't enforce: E's public key never leaves the device, and a W key signs one message. This document makes that behaviour concrete enough for independent wallets and signing devices to interoperate and to restore each other's seeds.

## Specification

This document covers key derivation, descriptors, PSBT fields and recovery for P2QOP outputs. It's wallet-level and none of it is consensus. Everything marked *to be assigned* (the BIP 43 purpose and the PSBT key types) is a placeholder until a number is allocated. The consensus rules are in bip/qop.md, and the wallet rules the security argument needs are in bip/qop.md section 8.

### 1. Derivation

All derivation is hardened, so no extended public key can derive any QOP key. This follows the rule that E's public key never leaves the device.

- **Address path.** `m / QP' / coin' / account' / change' / index'`. QP is the BIP 43 purpose, *to be assigned*. `coin` is 0 for mainnet and 1 for test networks. `change` is 0 or 1.
- **E key.** `d` is the private key at `address path / 0'`, and `P = d·G`.
- **W seed.** `s` is the 32-byte private key at `address path / 1'`. It is used only as hash input.
- **W chain secrets.** `x_i = H_QOP/wallet/chain(s || byte(h) || be32(j) || byte(i))[0:16]` for i = 0..15, where h is the tree height (0 for the single form) and j the position (0 for the single form).
  - The tag "QOP/wallet/chain" is wallet-level. It is not one of the consensus tags.
  - **Why h is hashed.** Without h, `s || be32(j) || byte(i)` would give a single-form key and position 0 of a tree from the same path the same chain secrets. A signature digit of 0 reveals `x_i` itself, so a spend from one would hand over that chain of the other.
- **One form per branch.** Each branch of an account (`.../branch'`) holds keys of one height h. 0' (receiving) and 1' (change) use h = 2, the default of bip/qop.md section 8. 2' holds script keys. 3' and above hold larger trees, for addresses that receive repeatedly and keys that sign off-chain, one h per branch. Two heights on one branch would put the same E key under two addresses, which bip/qop.md section 8 rules out. Wallets record h per branch, and the descriptor carries it (section 2).
- **Address.** As bip/qop.md sections 1 and 3.2 with the default layout [E, W]:
  - `h_E = H_TapLeaf(0xe2 || 0x21 || ser33(P))`;
  - W's control block is `0xe5 || h_E`, so `pt = H_QOP/seed(h_E)[0:16]`;
  - the chains, tips and K, or the tree content, follow spec 3.2;
  - `h_W = H_TapLeaf(0xe4 || 0x20 || content)`;
  - `q = H_TapBranch(sorted h_E, h_W)`.
- **Script keys** (OP_CHECKSIGQOP, `bip/qop-scripts.md` section 1) come from their own branch, `m / QP' / coin' / account' / 2' / index'`, with one height h for the branch.
  - `s` is the 32-byte private key at that path, used only as hash input.
  - `pt = H_QOP/wallet/pt(s || byte(h))[0:16]`, so every script key has its own pt and the proofs' no-multi-target argument (analysis/proofs.md section 3) holds.
  - Single form (h = 0): `ps = pt`, the chain secrets are as above with j = 0, and `C = K`.
  - Tree form: the key at position j has `ps = H_QOP/seed(pt || be32(j))[0:16]`, chain secrets as above, and `C` is the tree content of bip/qop.md section 3.2 with this pt.
  - The public key is `pt || C`, 48 bytes. It is shared with cosigners as is. It has no public derivation, so a cosigner hands over one key per index.
- **Cost.** One address takes one point multiplication and, per W key, 16 × 255 = 4,080 chain steps. A tree of height h takes 2^h times as many, so a default address (h = 2) takes 16,320, and devices keep larger trees moderate (h = 10 is about 4.2 million chain steps).

### 2. Descriptors

- `qop(KEY)` is a default [E, W] address, whose W leaf is a tree of height 2. `qop(KEY, h)` gives another height (1 ≤ h ≤ 24), and `qop(KEY, 0)` the single form.
- KEY is a private extended key with a fully hardened path ending in a hardened wildcard, for example `qop([f00dbabe/QP'/0'/0']xprv.../0'/*')`.
- A descriptor without a private key is invalid for `qop()`. There's no public derivation.
- **Script trees.** `qoptr(TREE)` is a version 3 output whose leaves are given explicitly. TREE is a leaf or `{TREE,TREE}`, and the program is the root, built as in BIP 341 with sorted branches. Leaves:
  - `e(KEY)` is an E leaf, and `w(KEY)` or `w(KEY,h)` a W leaf. The two take their keys from the same address path, as in section 1. A tree with both builds the default pair and can add other leaves beside it. A wallet never builds two different programs on one address path, with `qop()` or `qoptr()`: they would share the E key and the W chain secrets.
  - Any tapscript leaf of BIP 386 and miniscript, with leaf version 0xc0: its hash is `H_TapLeaf(0xc0 || ser(script))`, and its control block starts 0xc1. Two more fragments work over script keys QKEY:
    - `qpk(QKEY)` is `<QKEY> OP_CHECKSIGQOP`. It is satisfied by the stack `sig path`, and dissatisfied by two empty items.
    - `qmulti(k,QKEY_1,...,QKEY_n)` is `<QKEY_1> OP_CHECKSIGQOP OP_TOALTSTACK`, then for each later key `<QKEY_i> OP_CHECKSIGQOP OP_FROMALTSTACK OP_ADD OP_TOALTSTACK`, and finally `OP_FROMALTSTACK <k> OP_NUMEQUAL`. The witness carries `sig path` for each key in reverse key order, with two empty items for a key that doesn't sign.
  - **Miniscript types.** Both fragments are type B with properties d, u, e and s, the same as `pk()` and `multi_a()` less o and n, because each key consumes two stack items.
    - Satisfaction: each signing key contributes `sig` (266 or 267 bytes) and `path` (empty for h = 0, else 4 + 16h bytes), so with the default hash type 270 witness bytes for a single key (the signature with its 3-byte length prefix, and an empty path) and 274 + 16h for a tree, or 276 + 16h from h = 16, where the path needs a 3-byte length prefix. Each key that doesn't sign contributes two empty items, 2 bytes.
    - Dissatisfaction is two empty items per key and nothing else, since an empty `sig` beside a non-empty `path` fails (`bip/qop-scripts.md` section 1). So it is non-malleable, which is what e requires.
    - A W signature can't be changed by a third party (analysis/proofs.md section 3), so satisfactions are non-malleable when every key is a distinct one-time key.
  - QKEY is `[fingerprint/path]xprv.../2'/*'` with an optional `#h` for the tree height, for the wallet's own keys, or 96 hex characters (`pt || C`) for a cosigner's key.
  - A descriptor that names a cosigner's raw key is not ranged. For a wallet that makes many such addresses, each cosigner exports its keys up to the gap limit, and the coordinator writes one descriptor per index.
  - A W key in a script that signs over unconfirmed outputs takes a fresh position for each signature (bip/qop.md section 8). Such keys use the tree form.
- Watch-only wallets import the device's exported address roots as `addr()` descriptors. Each root is the bech32m encoding of `OP_3 <q>`, which starts with `bc1r`. The device exports roots up to the gap limit and more on request.
  - **No public derivation is possible.** An xpub works because public keys can be derived from public data. A W public key is a hash of chain ends, and the chain ends are one-way functions of the secret chain values, so anything that computes W keys for new indices can also sign with them. The same holds for P: a watcher able to compute E's leaf for new indices knows P. So every watch-only and coordinator setup works from exported lists.
  - **Batches.** A device exports roots in batches: a branch, a first index and a count, with the q values. A default address costs one point multiplication and 16,320 chain steps, so a batch of 10,000 is about 163 million hashes, under a minute on a laptop-class CPU with SHA instructions. A coordinator asks for the next batch when the unused roots run below the gap limit. Deposit services hold a batch per account.

### 3. PSBT fields

Key types are *to be assigned*. 0x30 to 0x36 below are placeholders.

**Inputs.**

| Name | Key | Value | Set by |
|---|---|---|---|
| PSBT_IN_QOP_DERIVATION | 0x30 \|\| q (32 bytes) | fingerprint (4) \|\| path (4 bytes per element, little-endian) \|\| byte(h), with h = 0 for the single form | creator or updater |
| PSBT_IN_QOP_CONTROL | 0x31 | the control block, leaf version included | signer |
| PSBT_IN_QOP_E_SIG | 0x32 | 64 or 65 bytes | signer |
| PSBT_IN_QOP_W_SIG | 0x33 | 266 or 267 bytes | signer |
| PSBT_IN_QOP_TREE_PATH | 0x34 | be32(j) \|\| N_1..N_h | signer |
| PSBT_IN_QOP_FOLLOWER | 0x35 | empty | signer |
| PSBT_IN_QOP_POSITION | 0x36 | be32(j), the tree position to sign at | coordinator |

**Outputs.**

| Name | Key | Value |
|---|---|---|
| PSBT_OUT_QOP_DERIVATION | 0x30 \|\| q | as the input field. The device recomputes q from its own seed to recognise change. |

The existing PSBT_IN_SIGHASH_TYPE (0x03) carries the hash type, and 0x04 is allowed for P2QOP inputs. No field carries P or any sibling hash before signing. The coordinator first learns a sibling from PSBT_IN_QOP_CONTROL, and only for an input that is being spent.

### 4. Signer rules

1. Recompute q from the seed and the derivation field. Refuse the input if it doesn't match.
2. Choose the leaf from the coordinator's request, E or W. A device may refuse E once the user has switched to W-only.
3. For W:
   - Sign at the position in PSBT_IN_QOP_POSITION, and refuse if it is missing for a tree key. Sign with the smallest valid counter.
   - Keep one counter per key (derivation path and height), never per wallet or descriptor, and a record of the message signed at each position. Write both durably before any byte of a signature leaves the device. Refuse a different message at a position that has signed; the identical message returns the same bytes. The record survives firmware updates and resets short of a seed restore.
   - Ordinary use (bip/qop.md section 8). The coordinator requests a signature at an address's next position only once a transaction carrying the previous position's signature has 6 confirmations (read by position from the witness `path`, not by txid), only over inputs with 6 confirmations or whose unconfirmed ancestors are all the wallet's own W transactions, and only after checking that nothing at that position or above is on the chain or in its mempool. Each position signs one transaction, broadcast at once and never replaced by the wallet; a key that may sign replacements, such as a fee bump's fee input, is an off-chain key. A device cannot see the chain, so these are the coordinator's duties; a device may cap W signatures per address and per hour. The device's record of positions is kept out of system backups and snapshots; a reinstall counts as a restore.
   - Off-chain signing (branches used for channels, pre-signed spends, coinjoin, payjoin and cosigning). Positions are reserved in blocks of 64. Before the first position of a new block, the device exports the key and the block; the coordinator writes it durably to every backup copy it keeps and acknowledges; only then does the device release the signature. Without the acknowledgement it refuses. A wallet without a current backup caps signature requests per key so that released, unconfirmed positions stay within 64 of the highest on the chain (−1 when none is).
   - A single-form key (`qop(KEY, 0)`) signs once. It is used only with the backup handshake above, recorded before its signature is released, and only over inputs with 6 confirmations.
4. Hash type 0x04 at an address with several inputs:
   - Sign the transaction-wide message once, on the lowest-indexed input spending that q.
   - Set PSBT_IN_QOP_FOLLOWER on the others.
   - Every input must have its spent output (PSBT_IN_WITNESS_UTXO), since the message commits to all of them.
5. Host check. The coordinator chooses the position and the hash type, and the device has to sign exactly what it was asked.
   - It compares the device's PSBT with the one it sent. Fields it set must come back unchanged. The device may add only the fields asked for: PSBT_IN_QOP_CONTROL and PSBT_IN_QOP_W_SIG, with PSBT_IN_QOP_TREE_PATH for a tree key, or PSBT_IN_QOP_E_SIG when it asked for E, and PSBT_IN_QOP_FOLLOWER where it asked for a follower. Any other field, or a signature it didn't ask for, rejects the response.
   - It computes `m` from its own copy of the transaction, and builds every witness itself, in consensus order and with no annex it didn't add.
   - For 0x04 it requires the lead on the lowest-indexed input spending each q and the follower flag on each of the others.
   - For each W signature it checks:
     - the control block has leaf version 0xe4 and the length of q's tree;
     - the signature has 266 bytes for 0x00, and otherwise 267 bytes ending in the requested type;
     - a tree path starts with the requested be32(j) and has length 4 + 16h;
     - the signature passes the consensus check with its own `m`, which recomputes W's leaf from the signature and requires it to reach q;
     - no counter below `ctr`, read big-endian, gives digits summing to 2040.
   - Short of a hash second preimage (about 2¹²⁸ work, 2⁶⁴ with Grover), a W signature that passes is the only one the key can give for that request (analysis/proofs.md section 9), so the device has nothing to hide data in. Anything that fails means the device is faulty or malicious; the coordinator discards the response and stops using the device.
6. W-only. A wallet may mark an account W-only: the device refuses E for its addresses, and every spend goes through W at 126.25 vB. Its signatures then leave no nonce for malicious firmware to leak a seed through, which E, like any Schnorr signature, does unless an anti-exfil protocol is used. Seed generation is a separate channel; W-only doesn't address it.
7. Never put P, an xpub, or a sibling of an input not being spent into the PSBT.
8. Retire an address once it has spent through E: the coordinator never shows it again and offers to sweep any coin that arrives there later. An address that receives repeatedly (a donation or deposit address) may sweep its coins through E with followers while secp256k1 is trusted, and is retired when it does; one that must stay published spends only through W.

### 5. Finalizer rules

- E: `[sig, control]`. W single: `[sig, control]`. W tree: `[sig, path, control]`. Follower: `[0x04]`.
- Before reporting the transaction final, apply bip/qop.md section 5 across all inputs:
  - every follower has a lead for its q at a lower input index;
  - no q has two leads.

  Checking each input's script on its own doesn't show validity for followers.

### 6. Recovery from the seed

1. For each account and change branch, derive addresses in order up to the gap limit, and further while used addresses keep turning up.
2. Find every output paying each q (by scanning the chain or through a block filter, using the q bytes), and every unconfirmed spend of those outputs in the node's mempool.
3. For every spend of an address, read the leaf version from the control block's first byte:
   - 0xe4 means W has signed. The path's first four bytes give the position j (a single-form key has none: its one key is used).
   - 0xe2 means E has signed.
   - For a script key (branch 2'), find the spends of the scripts it sits in, which takes their descriptors from the backup, and read j from the `path` item beside each OP_CHECKSIGQOP check whose 48-byte key is this key's. A script key whose descriptor is lost can't be restored from the chain.
4. Ordinary-use addresses (branches 0', 1' and the larger-tree branches used the same way) continue at `p + 2`, where p is the highest position seen in step 3 (−1 if none): the position after p may hold a signature that never reached the chain. A follower carries no path, so the position is read from its lead. If `p + 2` is past the tree's last position, W is unavailable at that address and its coins leave through E while secp256k1 is trusted. The first W transaction at each address after the restore pays a fee meant to confirm within a few blocks, and the wallet warns before re-sending coins that moved recently, since a spend from before the loss may still confirm.
5. Off-chain keys continue at position R = 64·max(B + 1, ⌊(p + 64)/64⌋ + 1), the first block start above both the highest block in the backup (B, or −1 with none) and the highest position seen plus 64 (p, or −1 with none). Single-form keys listed in the backup count as used, and a single-form key without a current backup counts as used if it holds coins.

Ordinary-use addresses need nothing but the seed. Keys that sign off-chain, such as a channel's, need the backup, since the chain can't show their positions.

### 7. Group keys in E

The proofs for MuSig2 and FROST were written for BIP 340's challenge. analysis/proofs.md section 7 argues that they carry over to E's recovery challenge; that is a mapping argument, not a new proof, and a wallet that uses a group key as an E key takes that on.

A group can hold E's key with BIP 327 (MuSig2), with three changes:
- the challenge is `H_QOP/challenge(R_x || ser(c) || m)`;
- the message input to the nonce coefficient is `ser(c) || m`;
- the aggregate key is used as a full point, with no x-only negation and no tweak.

Nonces are still negated to make R even. W stays a single signer's key. A group that wants a post-quantum path uses a tapscript leaf with OP_CHECKSIGQOP keys, one per member.

Partial signatures verify as in BIP 327, with the same three changes: `s_i·G = R_i' + e·a_i·P_i`, where `R_i'` is the signer's effective nonce, negated when R has odd y. The final signature is `R_x || Σ s_i`, and the node recovers `Q` from it like any E signature. If the x-only negation is kept, a group whose `Q` has odd y signs for `−Q`, and the spend fails the commitment check.

The argument that MuSig2's proof carries over to this challenge is in the proofs, section 7. It maps the published proof onto the new challenge and names the extra failure events; it is not a new proof. FROST is covered by the same mapping.

A threshold group can hold E's key with FROST (RFC 9591, ciphersuite FROST(secp256k1, SHA-256)), with the same three changes:
- the challenge is `H_QOP/challenge(R_x || ser(c) || m)` in place of the ciphersuite's H2;
- the message given to H4, and so to the binding factors, is `ser(c) || m`;
- the group key is used as a full point, with no x-only negation and no tweak.

The group commitment R must have even y, since E reads only `R_x`. When R has odd y, every signer negates both of its nonces before computing its share, which negates R. A share verifies as `z_i·G = R_i' + c·λ_i·PK_i`, where `R_i' = D_i + ρ_i·E_i`, negated when R has odd y. The signature is `R_x || Σ z_i`.

### 8. Not yet specified

- The BIP 43 purpose and the PSBT key types.

## Backward compatibility
Nothing here is consensus. The descriptors and PSBT fields are new; software that doesn't know them ignores the PSBT fields as BIP 174 requires and can't produce P2QOP addresses. BIP 32 derivation is unchanged; P2QOP only uses hardened children.

## Reference implementation
`reference/python/`: derivation (`wallet_vectors.py`), signing (`qop_sign.py`), the host check (`qop_host.py`) and group signing (`group_e.py`, `group_frost.py`).

## Test vectors
Derivation vectors (BIP 32 test seed 1, placeholder purpose 9000') are in vectors/wallet_vectors.json, made by reference/python/wallet_vectors.py from section 1 directly, not from the test key classes in reference/python/qop_sign.py. They cover addresses, script keys at h = 0 and h = 2, and two `qoptr()` trees. The cosigner key in the 2-of-2 example is BIP 32 test seed 2 at `m/9000'/0'/0'/2'/0'`. reference/python/wallet_vectors_check.py spends each single-form address through E and W and checks both spends with the consensus reference.

Host-check vectors are in vectors/host_vectors.json, made by reference/python/host_vectors.py and run by reference/python/test_host.py (247 checks over 89 vectors). They take every negative case by changing what the host asked for, by adding or removing response fields, or by reusing signature bytes from another vector, so no key in them signs twice and no test signer departs from honest signing. The one non-minimal counter is the existing signature in vectors.json.

Group signing vectors for E are in vectors/group_vectors.json, made by reference/python/group_e.py: 2-of-2, 3-of-3, a repeated key, and aggregate keys with both y parities. Each vector gives the member keys (test only), nonces, aggregate nonce, partial signatures, final signature and the spending transaction. The script checks four things:
- its key aggregation against BIP 327's own key aggregation vectors;
- every partial signature;
- the final spend with the consensus reference and the Rust verifier;
- that unchanged BIP 327 signing, or keeping only the x-only negation, is rejected.

The nonces in the vectors are derived from fixed test seeds so the vectors reproduce. A real signer uses BIP 327 NonceGen.

Threshold vectors are in vectors/frost_vectors.json, made by reference/python/group_frost.py. They cover 2-of-3 with each pair of signers, 3-of-5 with two different sets, and a 2-of-2. Between them they include R with both y parities and group keys with both y parities. Each vector gives the shares (test only), commitments, signature shares, final signature and spending transaction. The script checks four things:
- plain RFC 9591 signing against the published FROST(secp256k1, SHA-256) vector: shares, nonces, commitments, binding factors, signature shares and the final signature;
- every signature share;
- the final spend, with the consensus reference and the Rust verifier;
- that plain RFC 9591 signing, or skipping the nonce negation when R has odd y, is rejected.

The dealer and the nonce randomness are fixed test values. A real group runs a distributed key generation and draws fresh nonce randomness for every session.

## Copyright

This document is licensed under the 2-clause BSD license.
