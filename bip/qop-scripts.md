```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: OP_CHECKSIGQOP: hash-based signature checks in P2QOP tapscript
  Authors: Connor Avila <Connoravila@gmail.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Requires: the P2QOP BIP (`qop.md`)
```

## Abstract

This document specifies OP_CHECKSIGQOP, a check of a hash-based one-time signature in version 3 tapscript, as a soft fork that requires the P2QOP soft fork (`qop.md`). It lets scripts such as multisig, timelocks and Lightning channels have a path that doesn't depend on secp256k1. A single-key check spends at 130.00 vB, and a 2-of-3 at 225.00 vB.

## Motivation
P2QOP's E and W leaves cover coins with one owner. Multisig, timelocked and Lightning scripts need a signature check inside tapscript, and every check tapscript has today uses secp256k1. OP_CHECKSIGQOP gives such scripts a path that doesn't, using the same one-time keys as W. It is a separate soft fork so that P2QOP can be reviewed and activated without it.

## Specification

This extends the core QOP proposal (`bip/qop.md`) and needs it active. We propose activating the two together; they are separate documents so that each can be reviewed alone, and so that the core could activate first if reviewers prefer. It gives version 3 tapscript a hash-based signature check, so scripts (multisig, timelocks, Lightning) can have a post-quantum path. The core proposal works without it: its E and W leaves cover single-owner coins, and its tapscript leaf runs today's tapscript with 0xbb as OP_SUCCESS187. Notation and every hash are as in `bip/qop.md`.

### 1. OP_CHECKSIGQOP (0xbb), in version 3 tapscript only
- **Where it applies.** Only in 0xc0 leaves of version 3 programs. Everywhere else 0xbb remains OP_SUCCESS187, so version 1 is unchanged.
- **Stack:** `sig path pubkey` → `bool`, with `pubkey` on top.
- **Fail** if fewer than 3 items are on the stack, or if `pubkey` is not 48 bytes.
- **Empty `sig`:** fail unless `path` is empty too. Otherwise pop the three items and push the empty vector (false).
- **Non-empty `sig`:**
  1. Subtract 315 + ⌊len(path)/4⌋ from the validation-weight budget, and fail if it goes negative. For a single key that is 315; for a tree of height h it is 316 + 4h.
  2. `sig` is 266 bytes, or 267 bytes with a hash type. The hash type may not be 0x00 when present, and may not be 0x04.
  3. `m` is BIP 342's signature message.
  4. Let `pt = pubkey[0:16]` and `C = pubkey[16:48]`.
  5. **Single key** (`path` empty): `ps = pt`, and `K` is recovered as in bip/qop.md section 3.2. Fail unless `K = C`.
  6. **Key tree** (`path` non-empty): parse `path` as in bip/qop.md section 3.2's tree form, failing on the same conditions.
     - `ps = H_QOP/seed(pt || be32(j))[0:16]`. Recover `K`, then compute the tree form's `content` (32 bytes), using this `pt`.
     - Fail unless `content = C`.
  - **Why a full 32-byte C.** Whoever holds the script knows the key, perhaps for years: a cosigner, for example.
    - For a single key that has not signed, a forgery needs a second preimage on 256 bits: 2^256 classical, 2^128 with Grover.
    - Tree nodes stay 16 bytes, so a tree key is at 2^128 / 2^64.
    - So is any key whose signature someone holds, as a channel peer holds commitment signatures. That bound is W's own, and wider nodes would not raise it.
  7. Pop the three items and push `0x01`. A failure in steps 2 to 6 fails the script; it does not push false.
- **Why 315.** One check costs about 2,060 compressions. Measured through Core's VerifyScript (i3-N305, 13 December 2026), one single-key check costs 6.3 BIP 340 verifications with the portable SHA-256, 5.4 with SSE4.1, and 1.2 with SHA-NI. At 315 WU per check that is one BIP 340 equivalent per 50 WU with the portable SHA-256, BIP 342's own rate, and one per about 260 WU with SHA-NI.
  - An honest check carries at least 269 witness bytes of `sig` (266 bytes and a 3-byte length) plus a 49-byte push of `pubkey` and the opcode, so a script with one check never runs out of budget.
  - The tightest honest scripts are k-of-k. `<K> OP_CHECKSIGQOP OP_VERIFY` per key brings 321 bytes per key (signature 269, empty path 1, key push 49, two opcodes) plus about 90 fixed, and the `qmulti` form of the wallet specification 323. Any charge up to 321 keeps every honest k-of-k inside the budget. For a script one level deep in the tree, a charge of 330 would fail the first form from k = 10.
  - **Why the path is charged.** A tree key hashes h nodes and a leaf on top of the chains. A script can push one 388-byte path and check it many times, so without a charge an h = 24 check costs the same budget as a single key. An honest tree check carries its path as a witness item of len(path) + 1 bytes, so the term never pushes an honest script over budget.
  - **Measured on full blocks** (13 December 2026, one script thread, 1M WU, portable SHA-256, `core-tests/feature_qop_worst.py`). At a flat 300, checks cost 1.04 to 1.06 times Taproot's worst block per WU for a single key and 1.11 times for h = 24. At 315 plus the path term, 1.03 times for a single key and 0.81 for h = 24 (predicted beforehand at 0.96 to 1.04 and 0.76 to 0.84). One run each, on a laptop that was also syncing a node; the single-key figure is within run-to-run spread of parity.

### 2. Resource limits, measured
Whole blocks built to be as expensive per weight unit as each case allows, validated by Core with one script thread (13 December 2026, `core-tests/feature_qop_worst.py`), as a multiple of a block of BIP 342 checks at its budget:

  | Case | SHA-NI | Portable SHA-256 |
  |---|---|---|
  | OP_CHECKSIGQOP, single key, at budget | 0.22 (measured at 300) | 1.03 |
  | OP_CHECKSIGQOP, h = 24, at budget | 0.23 (before the path charge) | 0.81 |

- A node may cache successful OP_CHECKSIGQOP checks as it caches BIP 340 checks. The cache entry commits to every byte the check reads: the opcode, `m`, all 48 key bytes, the signature and the path. The budget charge, the empty-signature rule, the hash-type rules, the message and path parsing run before the lookup, on every execution.

### 3. Policy
- In version 3 tapscript, stack items up to 388 bytes are standard (a 267-byte signature, a tree path of up to 388 bytes). Version 1, and version 3 without this proposal, keep 80. The limit covers the items the script consumes, not the script or the control block.
- Before activation, a version 3 tapscript spend that executes 0xbb is non-standard, as an upgradable OP_SUCCESS.

### 4. Wallet rules
- **Opcode keys.** The first 16 bytes of an OP_CHECKSIGQOP key, `pt`, are unique to the key and never reused, since they seed every chain of the key. The wallet specification derives them from the key's own secret.
- Keys that sign channel states and other transactions that may never be broadcast follow `bip/qop.md` section 8, "Off-chain signing". OP_CHECKSIGQOP doesn't take 0x04, so every input a key signs takes its own position: a penalty sweep of a revoked to_local output and its HTLC outputs, all locked to one key, uses a position per input.
- **Channels.** A revocation path checks the revocation secret and a one-time signature of the honest peer, since the cheater knows the secret too. Commitments are TRUC transactions with a P2A output, and second-stage HTLC transactions are signed 0x83 (SINGLE|ANYONECANPAY), so fees can be raised without signing again. A peer that may be offline pre-signs its justice sweeps when each state is revoked, or its watchtower holds a key of its own in the revocation path. A tree of height h costs 4,080·2^h chain steps to generate, so channels use moderate trees (h = 16 is 65,536 positions) and splice to fresh keys as positions run low. A signature with its path is about 270 + 16h bytes on the wire, which caps the HTLCs one 65,535-byte commitment update can carry, about 120 at h = 16.
- **Script keys sign at positions.** A fee bump or a rebuilt transaction is a new message, so a script key that may sign more than once is a tree key, one position per signature.

### 5. Sizes (single input, measured on regtest with the reference node)

| Spend | vB |
|---|---|
| OP_CHECKSIGQOP, single key / tree h = 4 / tree h = 24 | 130.00 / 147.00 / 227.50 |
| 2-of-3 OP_CHECKSIGQOP | 225.00 |
| Schnorr AND OP_CHECKSIGQOP | 154.75 |
| Channel: commitment / revocation sweep / delayed spend | 244.25 / 160.00 / 143.75 |

### 6. Clarifications
1. Under OP_CHECKSIGQOP, hash types 0x00 and 0x04 fail as section 1 says, and every other hash type follows BIP 341's rules, so an undefined one fails too.
- In the tree case, `ps` uses `pubkey[0:16] || be32(j)`, and `pt` in the leaf and node hashes is `pubkey[0:16]`. Nodes are 16 bytes, as in bip/qop.md section 3.2. The full 32-byte content is compared with `C`.
- The budget starts, as in BIP 342, at 50 plus the serialized size of the whole witness: its item count, every item with its length prefix, the annex and the control block.
- Stack items and pushes over 520 bytes fail, as today.
- OP_CHECKSIG with a key of unknown length and a non-empty signature succeeds, as in BIP 342.
- A key that doesn't sign is dissatisfied by two empty items and nothing else. Accepting any `path` beside an empty `sig` would let a third party pad a non-signing cosigner's slot with up to 388 bytes, changing the wtxid and lowering the feerate of the spend. BIP 342 closes the same gap for its own opcodes by requiring an empty signature on failure.
- `m` is BIP 342's message with `key_version` 0x00 and `codesep_pos` the position of the last executed OP_CODESEPARATOR (0xffffffff if none), exactly as for OP_CHECKSIG in the same script.

## Backward compatibility
This is a soft fork on top of P2QOP. Before it activates, 0xbb in version 3 tapscript is OP_SUCCESS187, so any script using it can be spent by anyone, and such spends are non-standard (section 3). Wallets don't use OP_CHECKSIGQOP keys before activation. Version 1 tapscript is unchanged.

## Reference implementation
The second commit of the Bitcoin Core branch named in `qop.md` (deployment `qopscripts`, flag `SCRIPT_VERIFY_QOP_SCRIPTS`, active only with P2QOP), and `reference/python/` and `reference/rust/` with the scripts switch on.

## Test vectors
`vectors/vectors_scripts.json` holds 26 transactions in the format of the test vectors of `qop.md`, checked with both deployments active. They cover the opcode at every key form, the budget used exactly and one short for a single key and for an h = 24 key whose path is charged, a key that doesn't sign with an empty and a padded path, the opcode inside a branch that runs and one that doesn't, and the two transactions that `vectors.json` shows valid before this deployment. In Bitcoin Core it is a separate deployment (`qopscripts`, flag `SCRIPT_VERIFY_QOP_SCRIPTS`), active only with QOP; the Bitcoin Core branch carries it on top of the QOP deployment.

## Copyright

This document is licensed under the 2-clause BSD license.
