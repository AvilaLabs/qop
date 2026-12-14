# Readings taken while writing the Python reference

The reference was written from an earlier draft of `bip/qop.md`. These are the places where that draft left a choice, with the reading the reference took. The current text states each one, in the section given.

1. Tag strings are the text after `H_`: "QOP/seed", "QOP/digits", "QOP/key", "QOP/salt", "QOP/leaf", "QOP/node", "QOP/tree", "QOP/challenge", "QOP/txwide". (Notation)
2. `ctr` is hashed as the raw two bytes `sig[8:10]`. The signer writes the counter big-endian. (3.2)
3. `d` is 32 bytes and the digits are its first 16 bytes, each 0 to 255. A digit of 255 means no chain steps. (3.2)
4. A 64-byte signature means hash type 0x00. Hash type 0x04 needs the 65- or 267-byte form. An undefined hash type fails when the message is computed. (3)
5. `sha_annexes` counts inputs that spend exactly `OP_1 <32 bytes>` or `OP_3 <32 bytes>`. Followers' annexes count. (4)
6. `version` is serialized as the two's-complement 4 bytes of the signed 32-bit value. (4)
7. If any input fails, the section 5 rule doesn't matter: the transaction is invalid already. The vectors report `tx_rule` as "ok" in that case. (5, Test vectors)
8. A fact is recorded only when the whole input succeeds, commitment included. Two inputs with the identical lead witness for one program are two facts, and fail. (5)
9. `[0x04, annex]` is an annex plus a follower. `[0x04]` alone has no annex and is a follower. (2)
10. For an unknown leaf version, the content is the last remaining item and items below it are unconstrained. (2)
11. The leaf version is `c[0] & 0xfe`, and the low bit of `c[0]` must be 1 for every version. (2)
12. E's key-path message takes the annex bit from the input's own annex, and `sha_annex` is SHA256 of the serialized annex including its 0x50 byte, as in BIP 341. (3.1)
13. Tree form: the stack is `sig` then `path`; `byte(l)` and `byte(h)` are single bytes; leaf and node hashes are truncated to 16 bytes and the tree hash keeps 32; a 4-byte path, h > 24 and j ≥ 2^h all fail. (3.2)

An earlier draft had a two-key "pair" form of W, with its own tag and stack order. It was replaced by the tree form before publication, and the readings that concerned it are dropped.
