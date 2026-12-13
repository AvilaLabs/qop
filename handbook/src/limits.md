# What isn't proved or tested

The security of the one-time signature, the recovery challenge and the separation between every hash in QOP is written up as an argument. The next step is turning it into proofs. MuSig2 and FROST were proved for BIP 340's challenge. For the recovery challenge we have a mapping argument that the published proofs carry over, not a new proof, and group keys as E keys stay a wallet's own risk until that is settled.

The forgery cost for a W key that has signed twice, a median of about 2²⁹ hashes over random pairs, comes from our own exact count. A second counting method agrees with it on 2,000 pairs, and real forgeries on 112 cheap pairs took 0.85 times the predicted work on average, within what chance allows. It has not been checked by anyone else. The 128-bit margins rest on Kudinov and Nick's model of quantum search.

Signing has only run on a laptop. Firmware that times key generation, signing, tree signing and address derivation on the ESP32 chip of the Blockstream Jade is built and matches our Python reference, and waits for the board. On a device the 4,080 hashes of each one-time key's generation and the average of 750 counter tries matter more.

A first draft of key derivation, descriptors and PSBT fields exists, with derivation vectors, including script keys and multisig leaves. It needs a BIP 43 purpose number and PSBT key types assigned. Silent payments (BIP 352) build the output from the receiver's public keys, and a QOP address publishes none, so paying a QOP wallet silently would need its own design.

Tools that check one input at a time will pass a follower on its own, since a follower's validity depends on its lead in the same transaction. Bitcoin Core's libbitcoinkernel verifies one input per call and has no QOP flag yet. PSBT finalizers and kernel users need the transaction-wide rule added before they can say a QOP transaction is valid.

The patched node has re-checked the 964 most recent mainnet blocks from our pruned node. A full replay from genesis is running as a fresh sync with QOP switched on for every block, and takes days. We did count the existing version 3 outputs on the chain at height 979,925. There are two. One has a 32-byte program and holds 20,000 sat, and the soft fork would lock it, as taproot locked the version 1 outputs made before it. The other has a 20-byte program and stays as it is.
