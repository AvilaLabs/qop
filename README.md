# QOP

QOP (Quantum Occluded Pair) is a draft soft fork for Bitcoin. It adds one output type, P2QOP, whose 32-byte program commits to two keys:

- **E**, a secp256k1 Schnorr key for everyday spends. Its public key is recovered from the signature, so the witness doesn't carry it.
- **W**, a hash-based one-time key (WOTS+C, 128-bit), that holds if secp256k1 doesn't. A default address holds four of them in a small tree.

Neither key appears on chain until it is used, and a spend through one never reveals the other. If secp256k1 breaks, unspent coins don't need to move first; they leave through W.

| Spend | vB |
|---|---|
| Taproot key path, for comparison | 57.50 |
| QOP through E | 66.00 |
| QOP through W, default address | 126.25 |
| Each extra coin at the same address, either path | 41.75 |

Several coins at one address are spent with one signature: the first input signs a message covering the whole transaction (hash type 0x04), and the others carry a one-byte follower. Everything a wallet needs for ordinary use is derived from its seed.

## Contents

- `bip/qop.md`: the consensus rules, on witness version 3.
- `bip/qop-scripts.md`: OP_CHECKSIGQOP, a later soft fork for post-quantum multisig and scripts, which needs the first.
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
cd reference/rust && cargo test --release     # same vectors, independent verifier
```

The functional tests in `core-tests/` run from the Bitcoin Core branch's `test/functional` directory after a build.

## Status

Draft. The witness version, the PSBT key types and the BIP 43 purpose are placeholders until assigned.

## License

Code is MIT. The BIP texts are BSD-2-Clause.
