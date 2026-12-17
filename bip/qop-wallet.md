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

- **Address path.** `m / QP' / coin' / account' / branch' / index'`. QP is the BIP 43 purpose, *to be assigned*. `coin` is 0 for mainnet and 1 for test networks. `branch` is 0 for receiving and 1 for change; the higher branches are under "One form per branch" below. A restored wallet's epoch accounts add one level, below.
- **E key.** `d` is the private key at `address path / 0'`, and `P = d·G`.
- **W seed.** `s` is the 32-byte private key at `address path / 1'`. It is used only as hash input.
- **W chain secrets.** `x_i = H_QOP/wallet/chain(s || byte(h) || be32(j) || byte(i))[0:16]` for i = 0..15, where h is the tree height (0 for a single-form script key) and j the position (0 for a single-form script key).
  - The tag "QOP/wallet/chain" is wallet-level. It is not one of the consensus tags.
  - **Why h is hashed.** Without h, `s || be32(j) || byte(i)` would give a single-form key and position 0 of a tree from the same path the same chain secrets. A signature digit of 0 reveals `x_i` itself, so a spend from one would hand over that chain of the other.
- **Epoch accounts.** A wallet restored from the seed derives its new addresses from `m / QP' / coin' / (2^30 + 16·d + v)' / b' / branch' / index'`. Here `H` is the restore's height as bip/qop.md section 8 defines it ("Restores from the seed"), `d = ⌊(H − B0) / 144⌋` is its day, `b = (H − B0) mod 144` is its block within that day, and `v`, from 0 to 15, is the device index. `d` stays below 2^26, about 184,000 years, so the account stays below 2^31.
  - **Founding sweep.** The restore's first sweep pays the address at index 0 of the account's receiving branch and sets nLockTime to `H`, and so do its replacements. The wallet never hands that address out, so only founding sweeps pay it.
  - **Signing there.** The wallet signs with no W key on the account until its signing device has validated a header at height `H + 145` (section 4, rule 9), the founding sweep it signed has confirmed six deep with the same bytes, the same wtxid, as the device checks from its own headers (rule 9), and no other transaction that spends a coin of the wallet pays the account's index-0 address. If any coin the founding sweep spends is spent by another transaction, a copy with a different witness included, or another transaction that spends a coin of the wallet pays that address, the wallet abandons the account. A payment to that address from anyone else changes nothing, so nobody can push the wallet off its account with dust. It signs nothing there and takes a later height for a new one.
  - **Discovery.** A later restore finds these accounts from the sweeps that fed them. For each sweep it sees from a known address whose nLockTime is a height of at least `B0`, it derives index 0 of the epoch accounts of that height for all 16 device indices and checks the sweep's outputs against them, and it repeats this for sweeps from the accounts it finds. That is 16 addresses per sweep, and a sweep is found however long after `H` it confirms.
- **Device index.** The user gives each device restored from the seed an index from 0 to 15. A device given none draws one at random and keeps it. Restores at different heights already derive different accounts, so the index separates restores made in the same block. Two restores with the same index in the same block share an account only if their founding sweeps are the same bytes. Sweeps that differ either spend a common coin, so that only one can confirm, or both pay the index-0 address, and in both cases each device sees what the founding-sweep rule above looks for and abandons the account if its own sweep isn't the only one there. E signatures in a founding sweep use fresh randomness, BIP 340's auxiliary data or an anti-exfil exchange, so two devices that build the same sweep in the same block still sign different bytes. Two restores that share an account are left only when both have the same index, both restore in the same block, and either both sign the identical dated sweep after a break or a source hides one sweep from the other device.
- **One form per branch.** Each address branch of an account holds keys of one height h. 0' (receiving) and 1' (change) use h = 2, the default of bip/qop.md section 8. 2' holds script keys, whose heights come from their descriptors. Branch b' for 3 ≤ b ≤ 24 holds trees of height h = b, so a restore from the seed knows every branch's height without a descriptor. Wallets use larger trees for addresses that receive repeatedly and keys that sign off-chain. Two heights on one branch would put the same E key under two addresses, which bip/qop.md section 8 rules out.
  - Generating a tree takes 4,080·2^h chain steps, so a wallet picks the smallest h that covers its use. h = 16 is about 267 million steps, minutes on a laptop and much longer on a signing device; h = 24 is about 68 billion, an hour or more on a laptop with SHA instructions. A wallet that restores scans the larger-tree branches it supports, and says which.
- **Certificate position.** In every tree on branches 0', 1' and 3'–24', the last position `j = 2^h − 1` holds the certificate key of the dated form (bip/qop.md section 3.2.1), and positions 0 to 2^h − 2 hold ordinary keys. Its leaf is `H_QOP/certleaf(pt || be32(j) || K_c)[0:16]`.
- **Dated chain secrets.** For the certificate key, `x_i = H_QOP/wallet/dated(s || byte(h) || be32(j) || byte(1) || byte(i))[0:16]`; for era key e, `H_QOP/wallet/dated(s || byte(h) || be32(j) || byte(2) || be32(e) || byte(i))[0:16]`; for day key i of era e, `H_QOP/wallet/dated(s || byte(h) || be32(j) || byte(3) || be32(e) || be32(i) || byte(ι))[0:16]` with chain index ι. Each key's public seed is the one bip/qop.md section 3.2.1 gives it. The kind byte keeps the three apart, and the tag keeps them apart from ordinary chain secrets.
  - The certificate key's tips are needed for the address. The binder and the calendars are built only when the wallet first needs the dated form at that address: the binder and one calendar are 2^15 keys, about 134 million chain steps.
- **Gate.** `κ = H_QOP/wallet/gate(s)[0:16]`, from the W seed, and `g = H_QOP/gate(κ)[0:16]`. κ never comes from d: a cosigner or anyone else who learns P or d must learn nothing about κ.
- **Script gate.** `γ = H_QOP/wallet/sgate(s)`, all 32 bytes, from the W seed of the address path, for gated tapscript leaves (section 2). Like κ, γ never comes from d.
- **Address.** As bip/qop.md sections 1, 3.1 and 3.2 with the default layout [E, W]:
  - `h_E = H_TapLeaf(0xe2 || 0x31 || ser33(P) || g)`;
  - W's control block is `0xe5 || h_E`, so `pt = H_QOP/seed(h_E)[0:16]`;
  - the tree content follows spec 3.2, with the certificate key's leaf at the last position;
  - `h_W = H_TapLeaf(0xe4 || 0x20 || content)`, and W's node is `n_W = H_QOP/sib(h_W[0:16])`;
  - `q = H_TapBranch(sorted h_E, n_W)`;
  - E's control block is the pair form `0xe3 || κ || h_W[0:16]`.
- **Script keys** (OP_CHECKSIGQOP, `bip/qop-scripts.md` section 1) come from their own branch, `m / QP' / coin' / account' / 2' / index'`. Their height h is in the descriptor, which the backup keeps (section 6), and h is hashed into every secret, so keys of different heights at one path stay apart.
  - `s` is the 32-byte private key at that path, used only as hash input.
  - `pt = H_QOP/wallet/pt(s || byte(h))[0:16]`, so every script key has its own pt and the proofs' no-multi-target argument (analysis/proofs.md section 3) holds.
  - Single form (h = 0): `ps = pt`, the chain secrets are as above with j = 0, and `C = K`.
  - Tree form: the key at position j has `ps = H_QOP/seed(pt || be32(j))[0:16]`, chain secrets as above, and `C` is the tree content of bip/qop.md section 3.2 with this pt.
  - The public key is `pt || C`, 48 bytes. It is shared with cosigners as is. It has no public derivation, so a cosigner hands over one key per index.
- **Cost.** One address takes one point multiplication and, per W key, 16 × 255 = 4,080 chain steps. A tree of height h takes 2^h times as many, so a default address (h = 2) takes 16,320, and devices keep larger trees moderate (h = 10 is about 4.2 million chain steps).

### 2. Descriptors

- `qop(KEY)` is a default [E, W] address, whose W leaf is a tree of height 2. `qop(KEY, h)` gives another height (2 ≤ h ≤ 24), the height of the key's branch (section 1). W has no single form.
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
  - **Gated scripts.** A tapscript leaf with secp256k1 keys that anyone besides the owner knows, a cosigner, a coordinator or a custody service holding the descriptor, is written `and_v(v:sha256(H),SCRIPT)`, with `H = SHA256(γ)` from the owner's address path (section 1). After a break, anyone holding the descriptor can compute every key in SCRIPT, but not γ: a preimage of a 256-bit hash, 2^256 classically and 2^128 with Grover, divided by the number of gated leaves an attacker targets at once. It adds 39 script bytes and a 33-byte witness item, 18.00 vB per spend; a 2-of-3 `multi_a` leaf measured 108.75 vB ungated and 126.75 vB gated on regtest. The device holding the owner's seed releases γ only inside a final witness, as it does κ, and the spend shows it, so an address is retired after a spend through a gated leaf as after an E spend. A group that can use a MuSig2 or FROST key in E (section 7) gets the same protection at E's size, since κ plays the part of γ.
  - QKEY is `[fingerprint/path]xprv.../2'/*'` with an optional `#h` for the tree height, for the wallet's own keys, or 96 hex characters (`pt || C`) for a cosigner's key.
  - A descriptor that names a cosigner's raw key is not ranged. For a wallet that makes many such addresses, each cosigner exports its keys up to the gap limit, and the coordinator writes one descriptor per index.
  - A W key in a script that signs over unconfirmed outputs takes a fresh position for each signature (bip/qop.md section 8). Such keys use the tree form.
- Watch-only wallets import the device's exported address roots as `addr()` descriptors. Each root is the bech32m encoding of `OP_3 <q>`, which starts with `bc1r`. The device exports roots up to the gap limit and more on request.
  - **Checking exports.** A host can't derive an exported root, so it can't tell an honest one from one that firmware chose. Before receiving to a batch, the user has a second device built from the same seed export the same batch, and the coordinator compares them. The checking device only exports: it signs nothing, since one signing device holds the seed at a time (bip/qop.md section 8). One check of the seed doesn't cover later batches.
  - **No public derivation is possible.** An xpub works because public keys can be derived from public data. A W public key is a hash of chain ends, and the chain ends are one-way functions of the secret chain values, so anything that computes W keys for new indices can also sign with them. The same holds for P: a watcher able to compute E's leaf for new indices knows P. So every watch-only and coordinator setup works from exported lists.
  - **Batches.** A device exports roots in batches: a branch, a first index and a count, with the q values. A default address costs one point multiplication and 16,320 chain steps, so a batch of 10,000 is about 163 million hashes, under a minute on a laptop-class CPU with SHA instructions. A coordinator asks for the next batch when the unused roots run below the gap limit. Deposit services hold a batch per account.

### 3. PSBT fields

Key types are *to be assigned*. 0x30 to 0x38 below are placeholders.

**Inputs.**

| Name | Key | Value | Set by |
|---|---|---|---|
| PSBT_IN_QOP_DERIVATION | 0x30 \|\| q (32 bytes) | fingerprint (4) \|\| path (4 bytes per element, little-endian) \|\| byte(h) | creator or updater |
| PSBT_IN_QOP_CONTROL | 0x31 | the control block, leaf version included | signer |
| PSBT_IN_QOP_E_SIG | 0x32 | 64 or 65 bytes | signer |
| PSBT_IN_QOP_W_SIG | 0x33 | 266 or 267 bytes | signer |
| PSBT_IN_QOP_TREE_PATH | 0x34 | be32(j) \|\| N_1..N_h | signer |
| PSBT_IN_QOP_FOLLOWER | 0x35 | empty | signer |
| PSBT_IN_QOP_POSITION | 0x36 | be32(j), the tree position to sign at | coordinator |
| PSBT_IN_QOP_DAY | 0x37 | be32(t), the day to sign at with the dated form | coordinator |
| PSBT_IN_QOP_DATED | 0x38 | dpath \|\| esig \|\| epath \|\| csig, as bip/qop.md section 3.2.1 | signer |

**Outputs.**

| Name | Key | Value |
|---|---|---|
| PSBT_OUT_QOP_DERIVATION | 0x30 \|\| q | as the input field. The device recomputes q from its own seed to recognise change. |

**Global.**

| Name | Key | Value | Set by |
|---|---|---|---|
| PSBT_GLOBAL_QOP_CHAIN | 0x30 | a chain proof (section 4, rule 9): be16(k) \|\| k headers of 80 bytes \|\| compact_size(n) \|\| the first header's coinbase without witness, n bytes \|\| byte(d) \|\| its merkle branch, d hashes of 32 bytes | coordinator, for a device that takes no header stream |

The existing PSBT_IN_SIGHASH_TYPE (0x03) carries the hash type, and 0x04 is allowed for P2QOP inputs. No field carries P or any sibling hash before signing. The coordinator first learns a sibling from PSBT_IN_QOP_CONTROL, and only for an input that is being spent.

### 4. Signer rules

1. Recompute q from the seed and the derivation field. Refuse the input if it doesn't match.
2. Choose the leaf from the coordinator's request: W at a position when PSBT_IN_QOP_POSITION is present, the dated form when PSBT_IN_QOP_DAY is, E when neither is. A device may refuse E once the user has switched to W-only.
3. For W:
   - Sign at the position in PSBT_IN_QOP_POSITION, and refuse if it is missing for a tree key. Sign with the smallest valid counter.
   - Keep one counter per key (derivation path and height), never per wallet or descriptor, and a record of the message signed at each position. Write both durably before any byte of a signature leaves the device. Refuse a different message at a position that has signed; the identical message returns the same bytes. The record survives firmware updates and resets short of a seed restore.
   - Ordinary use (bip/qop.md section 8). Positions are signed in order. The device's record is kept out of system backups and snapshots; a reinstall counts as a restore, after which the device signs no position it derived before. The coordinator stores the unsigned PSBT durably before it sends a W request, so that after a crash it can ask again for the identical message and get the same bytes.
   - Dated form. The device signs day t only when its own highest validated height `hv` (rule 9) is at least `T(t) + 6` and below `T(t + 1)`, with `T(t) = B0 + 144·t`, only above the last day it recorded for that address, and after a restore only at days of t0 + 2 or later, where t0 is the day of its restore height (bip/qop.md section 8). The host names the day in PSBT_IN_QOP_DAY, but it can't make the device sign a day that hasn't come, since it can't produce the headers. The device records the day before the signature leaves. The certificate and era signatures are fixed and may be released again.
   - Script keys (branch 2'). Positions are reserved in blocks of 64. Before the first position of a new block, the device exports the key and the block; the coordinator writes it durably to every backup copy it keeps and acknowledges; only then does the device release the signature. Without the acknowledgement it refuses. A wallet without a current backup caps signature requests per key so that released, unconfirmed positions stay within 64 of the highest position confirmed at least six blocks deep (−1 when none is). A single-form script key signs once, recorded before its signature is released.
4. Hash type 0x04 at an address with several inputs:
   - Sign the transaction-wide message once, on the lowest-indexed input spending that q.
   - Set PSBT_IN_QOP_FOLLOWER on the others.
   - Every input must have its spent output (PSBT_IN_WITNESS_UTXO), since the message commits to all of them.
   - Before signing, the device compares every input's spent scriptPubKey with `OP_3 q` itself, and counts each match as its own coin in what it shows the user, whether or not the PSBT marks it. A follower needs no signature, so a coin of the user's that a host or a payjoin or coinjoin counterparty presents as someone else's would otherwise be spent by the lead without the user seeing it.
5. Host check. The coordinator chooses the position and the hash type, and the device has to sign exactly what it was asked.
   - It compares the device's PSBT with the one it sent. Fields it set must come back unchanged. The device may add only the fields asked for: PSBT_IN_QOP_CONTROL and PSBT_IN_QOP_W_SIG with PSBT_IN_QOP_TREE_PATH, and PSBT_IN_QOP_DATED when it asked for a day, or PSBT_IN_QOP_E_SIG when it asked for E, and PSBT_IN_QOP_FOLLOWER where it asked for a follower. Any other field, or a signature it didn't ask for, rejects the response.
   - It computes `m` from its own copy of the transaction, and builds every witness itself, in consensus order and with no annex it didn't add.
   - For 0x04 it requires the lead on the lowest-indexed input spending each q and the follower flag on each of the others.
   - For each W signature it checks:
     - the control block has leaf version 0xe4 and the depth the address was built with, 33 bytes for the default [E, W];
     - the signature has 266 bytes for 0x00, and otherwise 267 bytes ending in the requested type;
     - a tree path starts with the requested be32(j) and has length 4 + 16h;
     - the signature passes the consensus check with its own `m`, which recomputes W's leaf from the signature and requires it to reach q;
     - no counter below `ctr`, read big-endian, gives digits summing to 2040.
   - For a dated response it also checks that `dpath` and `epath` encode the requested day, that `path` is the address's last position, that the witness passes the consensus check of bip/qop.md section 3.2.1, and the smallest counter for each of the three signatures.
   - For keys derived as section 1 specifies, and short of a hash second preimage (about 2¹²⁸ work, 2⁶⁴ with Grover), a W signature that passes is the only one the key can give for that request (analysis/proofs.md section 9), so the device has nothing to hide data in. Firmware that builds its own trees could plant two keys whose 16-byte leaf hashes collide, at about 2⁶⁴ work on the device for each address, and choose between them, one bit per collision. Checking exported addresses on a second device (section 2) shows that each address comes from the seed; it doesn't rule this out. Anything that fails means the device is faulty or malicious; the coordinator discards the response and stops using the device. A discarded response still exposes the addresses rule 8 names.
6. W-only. A wallet may mark an account W-only: the device refuses E for its addresses, and every spend goes through W at 126.25 vB. Its signatures then leave no nonce for malicious firmware to leak a seed through, which E, like any Schnorr signature, does unless an anti-exfil protocol is used. Seed generation is a separate channel; W-only doesn't address it.
7. Never put P, an xpub, or a sibling of an input not being spent into the PSBT.
8. Retire an address once it is E-exposed (bip/qop.md section 8), that is, once any E control block for it has left the device. The control block holds κ, so this holds with or without a signature, whether or not the response passes the host check or anything is broadcast, and when the control block reaches someone else in a PSBT. The coordinator durably marks the address before it sends a request for E there. A refusal that returns no field on any input clears the mark, and any other outcome keeps it, a crash or a timeout included. A response that carries an E control block on any input also exposes that input's address, even when E wasn't asked for. The chain can't show a control block that was never broadcast, so these marks are never rebuilt from the chain; a restore retires every earlier address anyway (section 6). The coordinator never shows a retired address again and offers to sweep any coin that arrives there later. P2QOP keys don't sign messages. An address that receives repeatedly (a donation or deposit address) may sweep its coins through E with followers while secp256k1 is trusted, and is retired when it does; one that must stay published spends only through W.
9. Chain view. A device that signs the dated form or restores from the seed keeps its own view of the chain and takes no height from the host.
   - It starts from a checkpoint in its firmware: a block's height, hash and nBits, the last 11 timestamps, and the timestamp of the first block of its 2016-block period. The host sends headers over the device's own channel, not in the PSBT. The device checks each one as a node does: the link to the previous header, the proof of work against nBits, nBits as the retarget rule gives it, and a timestamp above the median of the previous 11. It keeps the last 144 headers and moves to a branch from one of them only if that branch has more work. Its highest validated height, `hv`, is written durably, survives as the position record does, and never decreases.
   - The host proves a transaction's confirmation with the coinbase transaction without its witness, the coinbase's witness reserved value, the coinbase's merkle branch to the header's merkle root, and the transaction's branch to the witness root the coinbase commits to (BIP 141). The two branches must have the same length. The device accepts the proof only for a header in its chain, and drops the confirmation if that header leaves it. The wallet saves the proof, about 1 KB, when the sweep confirms, since a pruned node may delete the block before the device next connects; the device checks it all the same, so a saved proof needs no trust. For a block older than the headers it keeps, the host adds every header from that block up to one the device keeps, and the device checks that each links to the one before; the kept header commits to the rest by hash.
   - A device needs headers only for a restore, a dated signature, and the first W signature on its epoch account with the founding sweep's proof. Ordinary signing needs none. A device left unused catches up from its last header, or from its checkpoint: a year of headers is about 52,600 of them, 4.2 MB, at three SHA-256 compressions each, well under a second of hashing at the ESP32-P4 rate of bip/qop.md section 8. A firmware update with a newer checkpoint shortens that and is never required.
   - Before a restore takes its height, the device asks the owner for the current date and hour, in UTC or as local time with its zone, and refuses a tip whose timestamp is more than two hours before the start of that hour or more than two hours after its end. The first refusal means the tip is stale, or no block has come for about two hours, and the device asks again later. The second means the stated time is wrong. A device with a clock it trusts compares the tip with that clock instead, two hours either way. bip/qop.md, Rationale "Dated keys", gives what this bounds.
   - A device that can't take a stream of headers, such as one that talks only through QR codes, takes a *chain proof* in PSBT_GLOBAL_QOP_CHAIN instead: consecutive headers, at least 12 of them, the first header's coinbase without its witness, and the coinbase's merkle branch to that header's merkle root. The device checks that the coinbase reaches the merkle root and reads the first header's height from it, as BIP 34 puts it there; that each header links to the one before; that each meets its own nBits; that nBits changes only at a height that is a multiple of 2016, and then by at most a factor of four; that each timestamp from the twelfth header on is above the median of the eleven before it; and that the headers' work adds up to at least 36 times the work of one block at the lowest target the device has accepted, which starts at its checkpoint's and is kept durably. `hv` is the highest height a proof has shown, and the owner's hour check is made against the last header. A founding sweep's confirmation is proved with a chain proof whose first header is the sweep's block, so the coinbase serves both proofs.
   - A host that lies to such a device has to mine headers with the work of 36 blocks at the highest difficulty the device has seen, 112 BTC in block rewards at today's subsidy. That bounds the lie by its cost, where a device that takes every header can't be shown a height above the true tip at all. With difficulty at its highest that is 36 headers; in our mainnet test, with difficulty 7% below the device's highest, it took 39, a 3,699-byte proof, a second or two of animated QR codes. If difficulty falls, the host sends more headers, so the device never needs a firmware update to keep working.

### 5. Finalizer rules

- E: `[sig, control]`. W: `[sig, path, control]`. W dated: `[sig, dpath, esig, epath, csig, path, control]`. Follower: `[0x04]`.
- Before reporting the transaction final, apply bip/qop.md section 5 across all inputs:
  - every follower has a lead for its q at a lower input index, or an input there that spent q through an unknown leaf version;
  - no q has two leads;
  - a dated lead with horizon `T` and each of its followers spend coins created at heights of at most `T − 100`, and the transaction goes in a block at height `T` or above. A finalizer that can't see the coins' heights leaves this check to the node it broadcasts through.

  Checking each input's script on its own doesn't show validity for followers.

### 6. Recovery from the seed

1. For each account and change branch, derive addresses in order up to the gap limit, and further while used addresses keep turning up. Add the epoch accounts of section 1 for every sweep found from a known address, from the sweep's nLockTime.
2. Find every output paying each q from any source, an index server included. A source that leaves something out can leave coins unfound, which a later restore with a better source recovers; it can't make a key sign twice, because steps 3 and 4 sign with no ordinary key derived before the restore.
3. While secp256k1 is trusted, move the coins at every restored address through E, with a lead and followers, to new addresses on the epoch account of the restore's height `H` (bip/qop.md section 8: the device's validated height once its tip has passed the owner's hour or its clock, past every block of the wallet's activity it sees, and past an epoch account that already shows activity), the first of them as the founding sweep of section 1, and retire the restored addresses.
4. Once secp256k1 is no longer trusted, move them through the dated form instead, at days `t0 + 2` and later, where `t0` is the day of `H` (bip/qop.md section 8, "Dated keys"), to the same epoch account.
5. Sign with no W key of the epoch account until the device has validated height `H + 145` and the founding sweep has confirmed as section 1 requires.
6. Script keys (branch 2') need their descriptors from the backup. A restore finds the spends of the scripts they sit in and reads j from the `path` item beside each OP_CHECKSIGQOP check whose 48-byte key is this key's. Each key continues at position R = 64·max(B + 1, ⌊(p + 64)/64⌋ + 1), the first block start above both the highest block in the backup (B, or −1 with none) and the highest position seen plus 64 (p, or −1 with none). A single-form script key listed in the backup counts as used, and one without a current backup counts as used if it holds coins. A script key whose descriptor is lost can't be restored from the chain.

Ordinary addresses need nothing but the seed, and no restore depends on its chain source. Script keys, such as a channel's, also need the backup, since the chain can't show their positions.

### 7. Group keys in E

The proofs for MuSig2 and FROST were written for BIP 340's challenge. analysis/proofs.md section 7 argues that they carry over to E's recovery challenge; that is a mapping argument, not a new proof, and a wallet that uses a group key as an E key takes that on.

A group can hold E's key with BIP 327 (MuSig2), with three changes:
- the challenge is `H_QOP/challenge(R_x || ser(c̃) || m)`, where `c̃` is E's control block with the gate replaced by its hash (bip/qop.md section 3.1), so cosigners never see κ;
- the message input to the nonce coefficient is `ser(c̃) || m`;
- the aggregate key is used as a full point, with no x-only negation and no tweak.

Nonces are still negated to make R even. The aggregate key enters the nonce coefficient hash as its x-coordinate, as in BIP 327. W stays a single signer's key:
- A group address never holds one member's W leaf, since that member could spend alone. Its tree is E beside a tapscript leaf with OP_CHECKSIGQOP keys, one per member (`qop-scripts.md`), or that leaf alone.
- Every member knows the aggregate key, so after a break any member can spend through E. A group that needs coins safe from its own members after a break uses the script leaf alone.
- Whoever builds the address holds κ, and only the member who finalizes a spend needs it; the others sign without it, since the challenge holds g. That member releases the control block only once the group's signature is complete, so a session that aborts exposes nothing (section 4 rule 8). Members who don't hold κ can't spend through E after a break even knowing the aggregate key, but a group whose members all hold κ gains nothing from the gate. In a 2-of-3 where one key belongs to a service, the owner holds κ and the service doesn't.
- **An owner with cosigners for E.** One owner who holds W and κ can bring in cosigners for E who never learn P. The group signs for an aggregate key `Q`, the owner sets `P = Q + t·G` with `t` derived from its W seed, and after the session adds `e·t` to the aggregate `s`, as BIP 327 applies a plain tweak. The challenge and the nonce coefficient don't contain the key, so the cosigners sign without it. This suits a cosigning service for everyday E spends where the owner can always leave through W alone; it is not multisig, since W needs no cosigner. Against forgery this is at least as strong as a plain tweak the cosigners know, since an attacker who doesn't know t can be run by one who does and ignores it. analysis/proofs.md section 7 maps MuSig2's proof without tweaks; carrying BIP 327's tweak handling over to E is not yet written, so this arrangement is optional and at the wallet's own risk.

Partial signatures verify as in BIP 327, with the same three changes: `s_i·G = R_i' + e·a_i·P_i`, where `R_i'` is the signer's effective nonce, negated when R has odd y. The final signature is `R_x || Σ s_i`, and the node recovers `Q` from it like any E signature. If the x-only negation is kept, a group whose `Q` has odd y signs for `−Q`, and the spend fails the commitment check.

The argument that MuSig2's proof carries over to this challenge is in the proofs, section 7. It maps the published proof onto the new challenge and names the extra failure events; it is not a new proof. FROST is covered by the same mapping.

A threshold group can hold E's key with FROST (RFC 9591, ciphersuite FROST(secp256k1, SHA-256)), with the same three changes:
- the challenge is `H_QOP/challenge(R_x || ser(c̃) || m)` in place of the ciphersuite's H2;
- the message given to H4, and so to the binding factors, is `ser(c̃) || m`;
- the group key is used as a full point, with no x-only negation and no tweak.

The group commitment R must have even y, since E reads only `R_x`. When R has odd y, every signer negates both of its nonces before computing its share, which negates R. A share verifies as `z_i·G = R_i' + c·λ_i·PK_i`, where `R_i' = D_i + ρ_i·E_i`, negated when R has odd y. The signature is `R_x || Σ z_i`.

### 8. Not yet specified

- The BIP 43 purpose and the PSBT key types.
- A dated form for script keys (OP_CHECKSIGQOP), so that a channel or other off-chain key whose position backup is lost can still sign by date. Until then such keys depend on their backup, as Lightning channels do today.

## Backward compatibility
Nothing here is consensus. The descriptors and PSBT fields are new; software that doesn't know them ignores the PSBT fields as BIP 174 requires and can't produce P2QOP addresses. BIP 32 derivation is unchanged; P2QOP only uses hardened children.

## Reference implementation
`reference/python/`: derivation (`wallet_vectors.py`), signing (`qop_sign.py`), the host check (`qop_host.py`, for E, W and the dated form; it doesn't check OP_CHECKSIGQOP signatures or the dated form's height rule) and group signing (`group_e.py`, `group_frost.py`).

## Test vectors
Derivation vectors (BIP 32 test seed 1, placeholder purpose 9000') are in vectors/wallet_vectors.json, made by reference/python/wallet_vectors.py from section 1 directly, not from the test key classes in reference/python/qop_sign.py. They cover addresses, script keys at h = 0 and h = 2, and three `qoptr()` trees. The cosigner key in the 2-of-2 example is BIP 32 test seed 2 at `m/9000'/0'/0'/2'/0'`. reference/python/wallet_vectors_check.py spends each address through E and through W and checks both spends with the consensus reference.

Host-check vectors are in vectors/host_vectors.json, made by reference/python/host_vectors.py and run by reference/python/test_host.py (406 checks over 117 vectors). Each PSBT vector also lists the addresses the round leaves E-exposed under section 4 rule 8, which `qop_host.e_exposed` returns whether or not the response passes. They take every negative case by changing what the host asked for, by adding or removing response fields, or by reusing signature bytes from another vector, so no key in them signs twice and no test signer departs from honest signing. The one non-minimal counter is the existing signature in vectors.json.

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

## Acknowledgements
Thanks to hunterinvariants, who found that this document and bip/qop.md defined E-exposure differently and pointed out that the chain can't show an exposure that was never broadcast.

## Copyright

This document is licensed under the 2-clause BSD license.
