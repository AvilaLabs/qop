# QOP

QOP (Quantum Occluded Pair) is a draft soft fork for Bitcoin. It adds one output type, P2QOP. A holder moves coins to it once and keeps spending as today, for 8.5 vB more than a Taproot spend. From then on, coins at rest are out of a quantum attacker's reach, even if their public keys have leaked. If secp256k1 breaks, wallets switch to a hash-based signature, with no coin moved and no second fork, tripwire or deadline. The seed is the only backup for ordinary addresses: W signing keeps a note of used keys on the device, and losing it costs one move per address.

A P2QOP output's 32-byte program commits to two keys:

- **E**, a secp256k1 Schnorr key for everyday spends. Its public key is recovered from the signature, so the witness doesn't carry it. Its leaf also commits to a 16-byte gate, a secret kept with W, so a leaked Schnorr key alone can't spend it.
- **W**, a hash-based one-time key (WOTS+C, 128-bit), that holds if secp256k1 doesn't. A default address holds three of them in a small tree, and a fourth key that vouches for dated keys, one per day, which a wallet restored after a break uses without any record of what it signed before.

Neither key appears on chain until it is used, and a spend through one never reveals the other. If secp256k1 breaks, unspent coins don't need to move first; they leave through W. The exception is a coin at an address that has already spent through E, which wallets retire. A coin that arrives after an address's one-time keys have all signed leaves through E, or through a dated key after a break.

| Spend | vB |
|---|---|
| Taproot key path, for comparison | 57.50 |
| QOP through E | 66.00 |
| QOP through W, default address | 126.25 |
| Each extra coin at the same address, either path | 41.75 |
| QOP through a dated key (after a restore, once per address) | 375.25 |

Several coins at one address are spent with one signature: the first input signs a message covering the whole transaction (hash type 0x04), and the others carry a one-byte follower. The backup is stateless: everything a wallet needs for ordinary use is derived from its seed. A restored wallet signs none of its old one-time keys again; it moves each address's coins once, through E or after a break with a dated key, so no chain source it asks can trick it into signing twice.

## Contents

- `bip/qop.md`: the consensus rules, on witness version 3.
- `bip/qop-scripts.md`: OP_CHECKSIGQOP, for post-quantum multisig and scripts. We propose activating it together with `qop.md`.
- `bip/qop-wallet.md`: derivation, descriptors, PSBT fields, signer and host rules, recovery from the seed.
- `reference/python/`: the consensus reference, a signer, the host check and the vector generators.
- `reference/rust/`: a second verifier, written from the specification text.
- `vectors/`: test vectors for consensus, the opcode, wallets, group keys and the host check.
- `analysis/`: the security arguments (`proofs.md`) and the scripts behind each measured number.
- `core-tests/`: functional tests for the Bitcoin Core implementation.
- `handbook/`: the source of the handbook at https://qop.avilalabs.org.

The Bitcoin Core implementation is on branch `qop` of https://github.com/AvilaLabs/bitcoin, based on v32.1, as two commits: the consensus rules, then the opcode.

## Running the checks

```
python3 reference/python/test_ref.py          # consensus vectors, both deployments
python3 reference/python/test_host.py         # host check
python3 reference/python/wallet_vectors_check.py
python3 reference/python/test_device.py       # device header checks, date checks, restore and epoch rules
python3 analysis/restore_model.py             # restore model checker, about two minutes, needs up to 8 GB
python3 analysis/date_bound.py                # how stale a tip can be after the date check
cd reference/rust && cargo test --release     # same vectors, independent verifier
```

The functional tests in `core-tests/` run from the Bitcoin Core branch's `test/functional` directory after a build.

## Status

Draft. The witness version, the PSBT key types and the BIP 43 purpose are placeholders until assigned.

## License

Code is MIT. The BIP texts are BSD-2-Clause.
