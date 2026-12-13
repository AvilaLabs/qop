# Ambiguities in bip/qop.md (most literal reading taken in qop_ref.py)

1. Tag strings. `H_QOP/seed` etc. are read as tags "QOP/seed", "QOP/digits", "QOP/key", "QOP/salt", "QOP/pair", "QOP/challenge", "QOP/txwide" (the text after `H_`). Spec does not say so explicitly.
2. Section 3.2 pair-form stack order. "two items, `sig` and `pair`" is read as stack[0] = sig, stack[1] = pair (witness order as serialized).
3. Section 3.2 `ctr` in the digit hash. `ctr` is hashed as the raw 2 bytes sig[8:10]; the spec marks be16 only for chain indices. The signer writes the counter big-endian.
4. Section 3.2 `ps` in the pair form: `slot` is appended to c[1:17] as one raw byte (0x00 or 0x01).
5. Section 3.2 digits: `d` is 32 bytes; a_i = d[i] for i = 0..15 uses the first 16 bytes only (each a_i is 0..255, chain steps j = a_i..254, so a_i = 255 gives zero steps).
6. Section 3.2 hash-type 0x04 on a 64-byte signature: a 64-byte sig means hash type 0x00 (default), never 0x04; 0x04 needs the 65/267-byte form. Likewise a 65-byte sig whose type byte is a BIP 341 non-defined value (e.g. 0x05) fails in the message step.
7. Section 3.1 E with m = 0 (single-leaf tree, empty path) is allowed literally; only W says "Fail if m = 0". The spec does not say whether that is intended.
8. Section 4 sha_annexes: "version 1 or version 3 program" is read as a scriptPubKey of exactly 0x51 0x20 <32> or 0x53 0x20 <32>. Followers' annexes also count (the annex is stripped before the follower test, step 1 precedes step 2).
9. Section 4 `le32(version)`: the signed int32 version is serialized as its two's-complement 4 bytes.
10. Section 5 vs failed inputs: "after every input has passed". If any input fails, qop_ref does not run the facts rule and reports tx_rule "ok" (valid is false anyway because of the input). The spec gives no tx_rule value for that case.
11. Section 5 fact definition: a fact is recorded only when the whole input (commitment included) succeeded. A W or E spend that fails the commitment is not a fact.
12. Section 5 "two facts for one program" also covers two different inputs carrying the identical lead witness (legal for E since the tx-wide message has no input index); read as fail.
13. Section 2 step 2 vs step 1: a stack of exactly [0x04, annex] is an annex plus a follower. A stack [0x04] alone has no annex (needs two items) and is a follower.
14. Section 2 unknown versions: after removing c, the content is the last remaining item (stack length >= 1 is guaranteed by the two-item rule). Extra items are ignored. 0xc0 handling: only the commitment is checked here (BIP 342 execution not implemented, per task).
15. Section 3.3 / 2: leaf version for BIP 342 is c[0] & 0xfe, so control bytes 0xc0/0xc1 give leaf 0xc0. A control byte whose low bit is 1 is required for every leaf version, including the unknown ones (spec step 3 applies before the version split).
16. Section 3.1 sighash fixes: BIP 341's key-path message is used with the spend_type annex bit taken from this input's own annex; the sha_annex field uses SHA256(ser(annex)) with the 0x50 byte included, as in BIP 341.
17. Section 3.1 hash types: hash type 0x04 is accepted only through the 65/267-byte forms and only on E and W; spec says "valid only on E and W signatures" and tapscript is not executed here, so no tapscript check of 0x04 exists.

## Tree form (added 2026-12-12, after the pair form was removed; entries 2 and 4 above referred to the pair form and are obsolete)
18. Tree-form stack order is sig first, then path.
19. `byte(l)` and `byte(h)` are single raw bytes.
20. Tags are "QOP/leaf", "QOP/node" and "QOP/tree". Leaf and node hashes are truncated to 16 bytes; the tree hash keeps all 32 bytes.
21. "Fail on any other length": a 4-byte path (h = 0) fails.
22. h > 24 and j ≥ 2^h are both outright failures.
