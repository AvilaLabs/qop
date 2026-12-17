# QOP security proofs (draft 2, 2026-12-13)

The model is the random oracle model, with every tagged hash and the untagged chain function F treated as independent random oracles. SHA-256 is a Merkle–Damgård hash, so treating it as a random oracle is a modelling choice. It is safe here because no secret value ever sits in a prefix position where length extension would matter. Quantum figures are Grover and BHT query counts. They are heuristic, not QROM proofs, except where a proof is cited. Notation follows bip/qop.md: n is the secp256k1 group order, q the 32-byte output program, c a control block, m a signature message. "Truncated" oracles output the first 16 bytes.

Each claim below gives a statement, the proof, the bound and the assumptions the proof rests on. Gaps the proof does not close are listed at the end of each section.

## 1. Domain separation

**Claim 1.** The QOP oracles (the fifteen tagged hashes and F) never receive the same SHA-256 input as each other or as the tagged hashes of BIP 340 and BIP 341.

*Proof.* Every tagged hash computes SHA256(SHA256(t) || SHA256(t) || x), so its input starts with a 64-byte prefix fixed by its tag. The QOP tags are QOP/seed, QOP/digits, QOP/key, QOP/salt, QOP/leaf, QOP/node, QOP/tree, QOP/challenge, QOP/txwide, QOP/gate, QOP/sib, QOP/certleaf, QOP/cert, QOP/era and QOP/dseed, all distinct from each other and from the BIP 340/341 tags (BIP0340/challenge, BIP0340/aux, BIP0340/nonce, TapLeaf, TapBranch, TapTweak, TapSighash), and their SHA-256 values differ, which anyone can check by computing them. So two different tags never share an input string, and in the random oracle model each tag is its own oracle.

That leaves the untagged chain function, F(i, u, x) = SHA256(ps || be16(i) || be16(u) || x), where u is the step. Its input is exactly 36 bytes (16 + 2 + 2 + 16; draft 1 said 52, which was wrong). Every tagged-hash input is at least 64 bytes, so F's input strings are never a tagged hash's. Within F, the fixed-width encoding of (ps, i, u, x) is injective. ∎

**Overlaps outside the claim.**
- *BIP 341's untagged hashes.* sha_prevouts and the other untagged hashes of BIP 341 take inputs that can have F's length; a one-input sha_prevouts is 36 bytes. Those values are public functions of the transaction, used only as message data, and no secret or verification target is ever compared with them. An overlap gives an attacker nothing it could not compute anyway.
- *W's two forms.* W's tree form and its dated form both commit H_TapLeaf(0xe4 || ser(H_QOP/tree(pt || byte(h) || r))). They differ only in how r is reached: an ordinary key's leaf is H_QOP/leaf and the certificate key's is H_QOP/certleaf, distinct oracles, so presenting one as the other needs a collision of 16-byte leaf hashes across two tags at the same position, a 2^128 second preimage.

**Consequence.** Every QOP oracle below can be modelled as independent. Within one tag, roles are kept apart by input: ordinary, calendar and binder leaves and nodes share QOP/leaf and QOP/node and differ only in their 16-byte tweak (pt, pd or pb), so making two coincide is a 2^128 event, divided by the number of targets as in section 3; the QOP/dseed inputs differ in length or kind byte; and QOP/seed's inputs, c[1:] and c[1:] || be32(j), differ in length modulo 32. The wallet tags (QOP/wallet/...) only derive secrets, and are kept apart by tag and length.

## 2. E, the key-recovery Schnorr leaf

**Setting.**
- The honest key is P = dG, with d uniform in [1, n).
- The address is q = Root(LeafE(P, g), path), where LeafE(P, g) = H_TapLeaf(0xe2 || 0x31 || ser33(P) || g) and g = H_QOP/gate(κ)[0:16] for the gate κ in E's control block c. The challenge hashes c̃, the control block with κ replaced by g.
- The adversary sees q, and after the first spend also P and c.
- It gets signatures on messages of its choice under (P, c) for any control block c that is valid for q and E (in QOP, only the one honest c).
- It wins by outputting (R_x, s, c*, m*) that the node accepts for q with leaf version 0xe2, on a message m* the honest key never signed under c̃*. (A control block that differs from the honest one only in a κ* with the same g carries the honest signature on an honest message. It changes the wtxid, not what is signed, and finding such a κ* is a 16-byte second preimage, 2¹²⁸.)

**Claim 2.** If the adversary makes Q_H oracle queries and wins with probability ε, then either it finds a collision or second preimage in TapLeaf/TapBranch, or there is an algorithm that computes d with probability about ε²/Q_H (forking lemma).

*Proof.* Let P* = e*⁻¹(s G − R) be the key the node recovers, where e* = H_QOP/challenge(R_x || ser(c̃*) || m*). Acceptance means Root(LeafE(P*, g*), path*) = q.

*Case A: P* ≠ P, or c̃* is not the honest c̃.* Then Root(LeafE(P*, g*), path*) = q = Root(LeafE(P, g), path), with different inputs at some point of the hash chain from leaf to root. That point gives a collision or second preimage in TapLeaf, TapBranch or QOP/sib (the pair form's single node is H_QOP/sib of its 16 bytes). Two control blocks of different lengths, with the same root, also give a collision somewhere along the path, since the leaf version, g and every sibling enter a hash.

*Case B: P* = P and c̃* = c̃.* Then sG = R + e*·P, where R is the even-y point with x-coordinate R_x and e* = H(R_x || ser(c̃) || m*) reduced mod n. This is a Schnorr signature on (c̃, m*) under P with the challenge H(R_x || ser(c̃) || m). The reduction B below turns such a forger into a discrete-logarithm solver.

*The reduction.* B gets a challenge point P and runs the adversary A with an address it builds itself. It derives W from its own random secrets, computes E's leaf from P, and publishes q. B knows every secret except d.

- *Hash queries.* B answers fresh queries with uniform values and repeats earlier answers.
- *Signing queries* on (c, m). B samples s and e uniformly from [1, n) and sets R = sG − eP, resampling if R is infinity or has odd y (about half the time). If R_x || ser(c̃) || m has already been queried, B aborts. Otherwise it programs H(R_x || ser(c̃) || m) = e and returns (R_x, s). R is uniform over even-y points, so each signing query aborts with probability at most (Q_H + Q_S)/(n/2).
- *Forking.* Let A output a case-B forgery whose challenge was the i-th hash query. B reruns A with the same random tape and the same answers to the first i − 1 queries, and fresh answers from query i on. By the forking lemma (Bellare and Neven's general form), B gets two case-B forgeries on the same query input with e₁ ≠ e₂ with probability at least ε_B(ε_B/Q_H − 1/n). The input fixes R_x, so R is the same, and s₁G − e₁P = s₂G − e₂P gives d = (s₁ − s₂)/(e₁ − e₂).

So ε_B ≤ √(Q_H · Adv_DL) + Q_H/n + Q_S(Q_H + Q_S)/2²⁵⁵ + 1/n, the last term for a forgery whose challenge was never queried. B's own random choices in the simulation are part of the coins that the forking replays. This is the standard forking bound for Schnorr, with c̃ in the place of the key.

*Many addresses.* With N addresses, B uses random self-reduction: address k gets P_k = P + t_k G for random t_k known to B. Each P_k is uniform and independent, B knows every other secret of address k, so it builds q_k and answers signing queries under P_k as above. A case-B forgery names its address through c* inside the hashed input, so both forked runs target the same k, and d = dlog(P_k) − t_k. Case B's bound is unchanged, with Q_H and Q_S counted across all addresses. Case A becomes a second preimage against any of N roots: 2²⁵⁶/N classical, 2¹²⁸/√N with Grover. ∎

**Related keys.** The attack BIP 340 prevents by hashing P takes a signature valid under P and turns it into one valid under P + tG, reusing the same e. Under QOP, the message m commits to the spent scriptPubKey, and so to q, under every hash type including ANYONECANPAY and 0x04 (where q is one entry of the list of every spent scriptPubKey), so for every hash type but 0x04 a signature is valid for one (q, c, m) only. Under 0x04 the message M is shared by every lead in the transaction, so a signature under (c, M) would also be valid for a related key at another program of the same transaction, if that program had the same control block c. Independently, e binds c. A related key P + tG gives the same root only through a collision (case A), so it has to live at a different address or position, and therefore under a different c and a different e. The one way to keep c fixed is two addresses with identical control blocks and related E keys. The default address rules that out, because E's control block contains W's leaf hash, W's public seed comes from E's leaf hash, and so W differs whenever E differs. Wallets that build other trees must not reuse a control block across addresses whose keys have a known relation. Hardened derivation means no relation is known.

**Bounds.**
- Classical, from this proof: the forking bound is not tight. With a generic discrete-log advantage of about t²/n and Q_H ≈ t, ε_B reaches 1 near t ≈ 2⁸⁵. The proof above certifies about 2⁸⁵ work, not 2¹²⁸.
- Classical, from tighter models: in the generic group model with a random oracle, Schnorr signatures need about 2¹²⁸ work (Neven, Smart and Warinschi 2009). The algebraic group model gives the same from discrete log (Fuchsbauer, Plouviez and Seurin 2020). Both treat a challenge H(R, m) whose message part is fixed before R. Here the hashed input R_x || ser(c) || m fixes c, and m fixes q and so P. That is the role key-prefixing plays in the multi-user versions of those proofs. This is the same footing BIP 340's 128-bit figure stands on.
- Case A against an honest tree is a second preimage at a fixed root: 2²⁵⁶ classical and 2¹²⁸ with Grover. Across N addresses the classical figure divides by N and the quantum one by √N (Grover with N marked roots), so 2²²⁴ and 2¹¹² at N = 2³². A collision figure (2¹²⁸, or 2⁸⁵ BHT queries with large quantum memory) applies only to trees an adversary helped build.
- E has no security against an adversary who can compute discrete logarithms, and doesn't claim any.

**Gaps.**
- The forking reduction loses a square root, as every forking proof of Schnorr does. The tight generic-group and algebraic-group proofs are cited above, not re-derived for this challenge.
- MuSig2 and FROST: see section 7.

## 3. W, the one-time key

**Setting.**
- Key: ps (16 bytes), secrets x_i (16 bytes) for i = 0..15, tip_i = F^255(x_i) along chain i, and K = H_QOP/key(ps || tips).
- Signing m: rho = H_QOP/salt(ps || tips)[0:8]. Take the digits a = H_QOP/digits(ps || rho || m || ctr)[0:16] with Σa = 2040, and reveal σ_i = F^{a_i}(x_i).
- The adversary sees one signature on a message of its choice. It wins with a valid signature on any other message.

**Claim 3 (one signature).** A forgery needs one of the following:
- (i) a second preimage of H_QOP/key at the 32-byte value K;
- (ii) either a first preimage under F(i, a_i − 1, ·) of the published σ_i, or a second preimage of F(i, u, ·) for some step u ≥ a_i at a point the adversary knows (an honest chain value it can compute from σ_i);
- (iii) a message m* ≠ m and counter ctr* with H_QOP/digits(ps || rho || m* || ctr*)[0:16] = a exactly.

*Proof.* The node recomputes the tips from the forged signature and requires H_QOP/key(ps || tips*) = K. If tips* ≠ tips, that is case (i). So tips* = tips. Then rho* must equal H_QOP/salt(ps || tips)[0:8] = rho, because consensus fixes it.

Let a* be the forgery's digits. If a*_i < a_i for some i, then σ*_i hashed forward to the tip passes through step a_i at some value y. Either y = σ_i, which means F^{a_i − a*_i}(σ*_i) = σ_i, a preimage chain ending at a specific point (case ii). Or y ≠ σ_i, with F^{255 − a_i}(y) = tip_i = F^{255 − a_i}(σ_i). Then there is a first collision along the chain, and since every step's oracle is tweaked by (ps, i, u) and the honest value is fixed, that is a second preimage of one specific F(i, u, ·), also case (ii).

So a*_i ≥ a_i for every i. Both vectors sum to 2040, so a* = a. If some σ*_i ≠ σ_i, the two chains from step a_i reach the same tip, and their first common output is a second preimage at one honest step, case (ii). Otherwise the forgery carries the honest σ under the honest digits on a message m* ≠ m, which is case (iii). ∎

**Bounds.**
- (i) is 2²⁵⁶ classical and 2¹²⁸ with Grover.
- (ii) has at most 16 + 2,040 targets: one first preimage per chain and one second preimage per honest step above the signature. Every query to F names its (ps, i, u) in the input, so it can hit only the one target with that tweak, with probability 2⁻¹²⁸ per query. With Q queries the success probability is at most about Q/2¹²⁸, and Grover needs about 2⁶⁴ (a target has about two preimages, which halves Grover's search, about 2⁶³·⁵).
- *Multi-target.* There's no gain across keys or addresses as long as ps differs. For a W leaf, ps is a hash of the whole sibling list. When the tree holds E's leaf, which qop.md section 8 requires of every tree with a W key, two addresses share ps only if they share E. Consensus doesn't require E: in a layout with no E, such as [W, T] with a script T shared by N users, every one of them has the same ps, each query is checked against all N keys at once, and the Grover figure falls to about 2⁶⁴/√N. (Draft 1 of the spec took ps from the first 16 bytes of the first sibling, which [E, [W, T]] with a shared T would have shared across every user of T. Spec 3.2 now hashes every sibling.) For an opcode key, pt is chosen by the owner.
- (iii) after the signature is a 128-bit match against a fixed target, also 2¹²⁸ and 2⁶⁴.
- *The 16-byte prefix.* A W leaf enters the tree as H_QOP/sib(k[0:16]), and an E spend shows k[0:16], so a forger can try to put a W leaf of its own under an address with any key tree whose leaf hash k′ = H_TapLeaf(0xe4 || ser(content′)) starts with the same 16 bytes. The node computes content′ = H_QOP/tree(pt || byte(h) || r) itself, with pt hashed from the spend's sibling list, and the only route to q passes through the address's own E leaf, so pt is the victim address's. A query for one address is therefore a query for no other: across N addresses, each with its prefix public, the forger still faces N separate 128-bit targets, 2¹²⁸ classically and 2⁶⁴ with Grover for each, with no 1/N or 1/√N gain. Two addresses share pt only if their sibling lists hash to the same 16 bytes, which takes about 2⁶⁴ addresses. A layout with no E leaf has no such per-address binding, the same exception as above.

**Adaptive messages and the 8-byte rho.** Before the signature, rho is a function of tips the adversary doesn't know, so it is uniform over 2⁶⁴ values from the adversary's view. The best attack on (iii) is to guess rho as r, then find two messages with equal digits under (ps, r) by a birthday search, and get one of them signed.
- The signer signs once, so only one guess can ever be tested. Success is at most 2⁻⁶⁴ × min(1, g²/2¹²⁹) for g digit-hash queries under that guess. That reaches its ceiling of 2⁻⁶⁴ at about 2⁶⁴·⁵ queries.
- Per victim key, that is about 2¹²⁸·⁵ work per expected success, and attacking N keys scales both the work and the successes by N.
- Quantumly, a BHT collision search for one guess costs about 2⁴³ queries for the same 2⁻⁶⁴ success, so about 2¹⁰⁷ per expected success. That is above the 2⁶⁴ target, though only heuristic.
- Rho cannot be shorter. With 7 bytes the classical figure drops to about 2¹²⁰·⁵.
- Rho is the same for every signature by one key, which matters only once a key has signed twice. That case is broken anyway.

**The owner.** The key's owner knows rho and ps, so the owner can find two messages with the same 16-byte digit vector, or two subtrees with the same 16-byte node, in about 2⁶⁴ work. That only lets owners spend their own coins two ways. Protocols must not treat a peer's one-time signature as binding the peer to one message; QOP's Lightning construction does not, since revocation uses hash secrets.

**Fixing rho by consensus.** In standard WOTS+C the signer samples rho at random, and the analysis needs rho unknown to the message chooser before signing. QOP's rho has that property for anyone who doesn't hold the tips, with 64 bits of entropy, which is what the computation above uses. After the signature, rho is public in either variant. The fixed rho adds the 2⁻⁶⁴ guessing bound above and nothing else.

**Two signatures.** With two signatures on different messages, the adversary can use any digit vector d with d_i ≥ min(a_i, b_i) and Σd = 2040. The success probability per oracle query is the number of such vectors divided by 256¹⁶, computed exactly by dynamic programming (twosig.py). Over 200 random pairs, the work is 2²⁰·⁷ at the minimum, 2²⁹·² at the median and 2⁴⁰·⁸ at the maximum. At about 15 million compressions a second on one core of this laptop (an estimate, not measured for this search), that is about a minute for the median pair and about a day and a half for the hardest. The 200 pairs are a random sample, not a worst-case bound. The earlier figure of about 2⁴⁰ was the hardest case, not the typical one. A W key that signs two different messages has to be treated as broken.

*Checked two other ways* (twosig_check.py, 13 December 2026). An inclusion-exclusion count over 2,000 new pairs agrees with the dynamic program on every pair: minimum 2¹⁹·⁵, median 2²⁸·⁷, maximum 2⁴⁴·⁵. Then real forgeries: for 112 pairs cheap enough to attack (predicted cost up to 2²⁰), a search with the real hash ran until it found a forgery that passes the node's W check. If the count is right, trials divided by prediction is exponential with mean 1. Measured: mean 0.85 (z = −1.6), geometric mean 0.45 against an expected 0.56 (z = −1.8), Kolmogorov-Smirnov D = 0.115 against 0.129 at 5%. The count is not rejected. The point estimates lean toward forgeries slightly cheaper than predicted, about 15% on the mean, a quarter of a bit. The first 52 pairs alone gave D = 0.201, just over their 5% line of 0.189; the next 60 brought it back.

**Tree positions.**
- *Moving a signature to another position.* The position j enters ps, so the recovered K at position j′ is a different value. Its leaf hash H_QOP/leaf(pt || be32(j′) || K′)[0:16] must equal the honest leaf at j′, a 2¹²⁸ match, after also passing the digit-sum check (about 1 in 748) and the rho check (2⁻⁶⁴).
- *Forging a position.* This means substituting a subtree at some level l ≤ h. That is a second preimage of H_QOP/leaf or H_QOP/node, truncated to 16 bytes, against one specific honest value. Replacing the top node r is still a 128-bit target, and only the final H_QOP/tree step is a 2²⁵⁶ match.
- *No factor of h.* Every leaf and node hash names pt, its level and its position in its input. So a query can hit only the one honest value with that tweak, with probability 2⁻¹²⁸. With Q queries over any mix of levels and positions, success is at most Q/2¹²⁸, and Grover's marked fraction is likewise 2⁻¹²⁸. The cost is about 2¹²⁸ classical and 2⁶⁴ quantum at every height. Draft 1 divided by h, which was wrong.

## 4. Followers and the transaction-wide message

**Hypotheses.** For a W lead, q's W key (or tree position) has signed nothing else; with two signatures the bounds of section 3 no longer hold. For an E lead the guarantee is classical only. The guarantee is that of the weaker of q's E and W leaves.

**Claim 4.** A follower input spending program q is valid only if the transaction carries, at a lower index, an input spending q whose E or W check succeeded with hash type 0x04 over M = H_QOP/txwide(…), or one that spent q through an unknown leaf version (an open fact). Such a leaf is spendable by anyone today (qop.md section 5), and no tree that qop-wallet.md builds holds one, so for those addresses only the first case arises. M commits to every prevout, amount, scriptPubKey and sequence, every output, the version, the locktime and every annex.

*Proof.* Direct from qop.md section 5: the rule runs after every input has passed, a fact is recorded only on full success, and there is at most one fact per program. An adversary who wants to spend a coin at q through a follower needs a valid lead for q in the same transaction. By Claims 2 and 3, that is a signature from q's owner over M, and M fixes the whole transaction. So the follower is spent exactly as the owner signed.

M has no input index and no witness data, so the lead's witness could be copied onto another input of the same program. A second copy makes two facts for q, which rule 1 rejects. Moving the only copy to a higher index leaves the inputs below it as followers with no earlier fact, which rule 3 rejects. Replay into another transaction changes M. ∎

**Gaps to test.**
- The rule must hold in every Core validation path: parallel script checks, the script execution cache and mempool acceptance. The functional tests (core-tests/feature_qop.py) cover mempool acceptance and block validation; the parallel-check path has no test of its own yet.
- A transaction with a fact and no followers must still be valid. That case exists in the tests.

## 5. OP_CHECKSIGQOP keys

**Single key, unsigned.** A cosigner who knows the 48-byte key (pt, K) but not the tips needs tips* with H_QOP/key(ps || tips*) = K, a preimage of a 256-bit value: 2²⁵⁶ and 2¹²⁸.

**After a signature, or for a tree key.** The bounds are those of section 3: about 2¹²⁸ and 2⁶⁴.

**A cosigner's choice of pt.** Each key's owner picks its pt, and a hostile cosigner can pick its own pt equal to the victim's. Every F, leaf and node query then names the same tweak for both keys. That gives the cosigner nothing: it knows its own chain values, which are different points under the shared tweak, and finding a preimage of one of the victim's values is still one specific 128-bit target per query, as in section 3. Sharing pt would matter only if many victim keys shared it, giving one query many targets. The wallet derivation gives every key its own pt (qop-wallet.md section 1), so a victim's targets never share a tweak with another victim's.

**Dissatisfaction.** A key that doesn't sign must be given two empty items: an empty `sig` beside a non-empty `path` fails (`bip/qop-scripts.md` section 1). So the witness of a k-of-n spend is fixed by its signers. A third party can't change a non-signer's slot, and it can't change a signer's slot without a forgery, so the opcode adds no wtxid malleability of its own.

## 6. Node changes from the review

**The cached transaction-wide message.** M depends only on the transaction and its spent outputs. A CTransaction can't change, and PrecomputedTransactionData fixes the spent outputs at Init. The cache lives in that transaction's QOPTxState, behind its mutex. Soundness comes from that, not from clearing: every write stores the same value, because M is a function of data fixed at Init. A late write, even from a check that outlives a clear, writes that same value. So every input sees the M an uncached computation would give. CheckInputScripts clears the state at the start of every pass for the sake of the facts, not M. Checkers over a CMutableTransaction (signing code, where witnesses change between calls) don't use the cache.

**The O(n log n) follower rule.** The original rule says no two facts share a program, and every follower has a fact for its program at a lower input index. The new code sorts the facts by program and rejects equal neighbours. A sorted list has two equal entries exactly when it has equal neighbours. With no duplicates there's at most one fact per program, so lower_bound finds that fact if it exists, and the follower is accepted exactly when the fact exists and has a lower index. The sort and the search compare programs only, never input indexes, so the order among facts for different programs doesn't matter. The two rules accept the same sets.

**The signature cache.** A QOP check's outcome is a deterministic function of the following:
- its kind (E, W, dated W or the opcode);
- the message m;
- the bytes it commits against (the program, or the opcode key's last 32 bytes);
- every witness item it reads: the signature with its hash-type byte, the control block or the key's first 16 bytes, the path, and for the dated form its other four items.

The digest covers all of them, each length-prefixed, so equal digests mean equal inputs short of a SHA-256 collision. Equal inputs give equal outcomes. The hash type sits inside the signature bytes, and m is computed from the transaction before the lookup, so a digest stored for one transaction or input can only match a check that would compute the same m from the same bytes. Facts are still recorded after every success, cached or not, and the transaction rule is never cached.

Only the pure check is cached. The budget charge of 315 + ⌊len(path)/4⌋ units, the empty-signature case (with its empty-path rule), the hash-type rules (including the bans on 0x00 and 0x04 under OP_CHECKSIGQOP), the message computation and path parsing all run before the lookup, on every execution.

QOP entries live in the same cache as BIP 340 and ECDSA entries but use their own salted hasher, so a QOP entry equals another kind only through a SHA-256 collision.

## 7. Group keys in E (MuSig2 and FROST)

**Signing.** A group signs for E with BIP 327, with three changes:
- the challenge is H_QOP/challenge(R_x || ser(c̃) || m), with c̃ the control block whose gate is replaced by g, in place of BIP 340's;
- the message given to BIP 327's nonce coefficient is ser(c̃) || m;
- the aggregate key is used as a full point P = X̃, with no x-only negation and no tweak. R is still made even by negating the nonces, as BIP 327 does.

FROST changes the same way.

**Claim 7 (sketch).**
- *Model.* H_TapLeaf, H_TapBranch, H_TapSighash, H_QOP/txwide and H_QOP/challenge are independent random oracles.
- *Statement.* MuSig2's security proof (Nick, Ruffing and Seurin 2021, under AOMDL in the random oracle model) carries over to E with the changed challenge. Its bound gains about Q²/2²⁵⁶ for collisions among the five oracles' outputs, and Q/2²⁵⁶ for queries on values never produced by an earlier query.

*Why.* The published proof uses the challenge input (X̃, R, m) in two ways. It reads off which aggregate key a forgery or query is about, and it needs the adversary to have fixed X̃, through its H_agg queries, before the challenge query. Both hold for (R_x, ser(c), m):
- *Reading off X̃.* m is a TapSighash output, or for hash type 0x04 an H_QOP/txwide output. The reduction finds its query in the table. A TapSighash query holds the spent scriptPubKey and so q. A txwide query holds every spent scriptPubKey, with no input index; the reduction tries each, and takes the q whose tree reaches a TapLeaf query on an E leaf matching the challenge. Two that match mean a TapBranch or TapLeaf collision. It then walks c's siblings up through the TapBranch table, and down to a TapLeaf query on 0xe2 || 0x31 || ser33(X̃) || g. Each step fails only through a collision in that table or an unqueried value.
- *Order.* For the same two reasons, the challenge query comes after the H_agg queries that fix X̃.

So a QOP challenge query is, up to those failure events, an H_sig query on (X̃, R, (c, m)), and the reduction answers it as one. In a forgery, the recovered key P* satisfies Root(LeafE(P*, g), path) = q, so P* = X̃ by case A of section 2. That is a MuSig2 forgery for X̃ on the message (c, m). Forking the challenge query keeps R_x, c and m, so q and X̃ stay fixed and the extraction goes through unchanged. The nonce coefficient covers ser(c) || m, everything in the challenge except R. The two-round simulation therefore stays as published.

*Status.* This is a mapping argument, not a re-proof. It says the published proof applies once the challenge is replaced, and it names the extra failure events. FROST's proofs (Komlo and Goldberg; Bellare, Tessaro and Zhu) use the challenge the same way, and the same mapping applies. Until someone outside checks this, group keys in E are a wallet's own risk, and qop-wallet.md section 7 says so.

## 8. The wallet rules keep one message per key

Section 3 holds only while no W key, or tree position, releases signatures on two different messages. This section checks that the wallet rules of qop.md section 8 and qop-wallet.md sections 1, 4 and 6 give that, and under which assumptions. Ordinary keys and dated keys need nothing but the seed. Script keys need a backup.

### 8.1 Ordinary keys

A position is *released* once any byte of its signature has left the device. An *incarnation* is the life of one signing device's record, from the seed's first use or a restore until the device is lost, wiped or rolled back.

**Assumptions.**
- O1. The device signs the positions of a key in order, refuses a second message at a position, and writes its record durably before any byte of a signature leaves. The identical message returns the same bytes (section 9).
- O2. While the first incarnation lives, no other device signs with the seed. Restored incarnations that live at the same time have different device indices v, or restore at different heights, or sign founding sweeps that differ, with sources that show each device the other's (qop-wallet.md section 1). A reinstall or a record rolled back from a backup or snapshot starts a new incarnation, as a restore.
- O3. A restored incarnation signs ordinary keys only on the epoch account of its restore height H and device index v, only once its device has validated height H + 145, and only once the founding sweep it signed has confirmed six deep with the same bytes, as its device checks from its own headers, and no other transaction that spends the wallet's coins pays that sweep's address. Its H is at least its device's validated height when it restores (qop.md section 8 can make it later, never earlier). The first incarnation signs only on the wallet's ordinary accounts.
- O4. A restore's validated height is at most 144 blocks behind the true tip (D2 of section 8.4), and a device's validated height is never above the true tip, since the device checks the proof of work itself.

**Claim 8a.** Under O1 to O4, no ordinary position releases signatures on two different messages.

*Proof.* Every ordinary key belongs to one account, and O3 lets one incarnation sign on each account. The wallet's ordinary accounts are signed only by the first incarnation. The epoch account of height H and index v is signed only by an incarnation restored at H with index v. Two such incarnations live at the same time: if their founding sweeps differ, they either spend a common coin, so at most one confirms with its own bytes, or both pay the account's index-0 address, which each sees, so by O3 at most one signs there; equal sweeps are ruled out by O2. Two one after the other: if the earlier one signed there, its device had validated height H + 145, which is at most the true tip (O4), so the later restore's height is at least H + 1 (O4) and its epoch account differs. So at most one incarnation signs on any account, and within it O1 refuses a second message at a position. ∎

Nothing here reads the wallet's spends, except that two restores made at once see each other's founding sweeps. A source that hides spends or coins can make a restore leave coins behind, which a later restore with another source recovers; it can't make a position sign twice. What a restore does take from its source is the newest block, and so its height, which O4 bounds.

**Gaps.** O4 is not enforced by consensus. The device's own check of the headers rules out a height above the true tip. A height more than 144 blocks behind needs a source that holds back every newer block and an owner who states a time about a day behind the true one, or, for a device that takes chain proofs instead of a stream of headers, a host that mines headers with the work of 36 blocks at the highest difficulty the device has seen. Such a restore can take the height of an earlier restore, and both then sign on one epoch account if the index matches too. qop.md section 8 takes H no lower than the latest activity of the wallet's that the restore sees, and moves past an epoch account that shows activity, so the source must also hide the earlier restore's transactions. Two restores made at once with the same index and height share an account if they sign identical founding sweeps, which E's fresh nonce randomness rules out before a break, or if a source hides one founding sweep from the other device. Unlike a day key (Claim 11b), an ordinary position signed twice this way has no consensus bound on what a forger can take.

The founding-sweep rule narrows the stale-height gap as well: when the source shows the wallet's confirmed activity, a later restore skips the account, so the reuse needs activity hidden too. analysis/restore_model.py checks these rules exhaustively in a small model that counts time in blocks, a few to a day, with three positions, three incarnations and two restores made at once. With the height right to within a day, every case holds: restores at once with different indices, with the same index at different heights, and with the same index at one height whose sweeps differ. Each rule's removal, a stale height with hidden activity, identical founding sweeps, and a device that trusts its host for the day each give the counterexample the model prints.

O2 also assumes the device knows when its record has been rolled back. A software wallet restored from an old file or snapshot may not. qop.md section 8 has such a wallet check its own node before each W signature, signing an address's next position only once its previous W spend has confirmed or is in the mempool, which reveals every rollback except one that loses a signature released and no longer visible, never broadcast or since replaced or dropped.

**What it costs.** A restore moves every address once: through E at 66.00 vB, plus 41.75 for each further coin, while secp256k1 is trusted, and through the dated form at 375.25 vB after a break, at day t0 + 2 or later. A transaction that never confirms uses up its position, which costs liveness, not safety. A default address's three positions take a sweep and two late payments; after that its coins leave through E, or the dated form after a break.

### 8.2 Script keys

Script keys (OP_CHECKSIGQOP) can't move their coins alone, so a restored wallet may have to keep signing with them. They can have many released positions that no chain shows, such as a channel's commitments, and a single-form script key has no spare position.

**Assumptions.**
- A1. The device keeps, per key (derivation path and height), a counter and the message signed at each position, and for a single-form key its one message. It refuses a second message. Both are written durably before any byte of a signature leaves, and survive every reset short of a seed restore. It releases a single-form key's first signature, and the first position of a new block of 64, only after the coordinator acknowledges the backup entry. It signs deterministically (smallest ctr).
- A2. Either the restore uses a backup copy holding every entry the coordinator has acknowledged, and those acknowledgements are true; or the restore treats every single-form key that holds coins as used, no released, unconfirmed position lies more than 64 above the highest position confirmed at least six blocks deep, and the restore's source shows every such confirmed spend of the key, so that its p is at least that position. With none, the highest is taken as −1, here, in the restore and in the coordinator's cap alike. A reorg deeper than six blocks, or a source that hides spends, breaks the second branch; the first branch reads nothing from the chain.
- A3. A seed is live on one signing device at a time. Any other restore, a test restore included, is a restore under A2.

**Claim 8b.** Under A1 to A3, no script key releases signatures on two different messages.

*Proof.* A second message for one key can only come from one of these sources.
- *A different transaction over the same coins:* a fee bump, a rebuilt coinjoin or payjoin, a PSBT re-request. For a single-form key, A1's record refuses it. For a tree key, the counter gives a new position. A repeat of the same message returns the same bytes.
- *The coins change under the key:* a payer's replacement, or a reorg that swaps the funding transaction. The new spend is a new message, and the same two cases apply.
- *Lost state.* A tree resumes at R = 64·max(B + 1, ⌊(p + 64)/64⌋ + 1), the first block start above both the backup's highest block B (−1 with none) and the highest visible position plus 64 (p = −1 with none). Under A2 no released position lies at or above R: in the backup branch every released position is inside an acknowledged block, and in the other branch every released position is at most 64 above p. A single-form key is in the backup if it ever signed, since none signs before its entry is acknowledged, or the restore treats it as used. (Draft 1 restarted at the block after the one holding the chain's highest position. With that position last in its block, one unbroadcast signature in the next block repeated a position.)
- *Two copies of the key.* The same key under two descriptors shares one counter, since A1 keys the counter by path and height. Two live devices are excluded by A3.
- *Two keys that are secretly one.* Chain secrets hash the height, and each branch holds one height, so distinct keys have distinct secrets. A script key's pt is its own (section 5).

None of these yields a second message from one key or position without breaking A1, A2 or A3. ∎

**Gaps.** A2 trusts the coordinator twice: its acknowledgement that the backup was written, and, without a current backup, its limit on unconfirmed positions, since the device can't see the chain. Without a current backup it also trusts the restore's chain source to show the key's confirmed spends. A single-form key whose signature was released and never confirmed, restored without a current backup, leaves its coin to E.

### 8.3 What the other rules are for

The anchors and change, TRUC, and the split of large spends don't carry Claim 8a or 8b. They keep the claims from costing anything: a coin never has to choose between a second W signature and an E spend that is unsafe after a break. A wallet that breaks the assumptions can lose coins, at the two-signature cost of section 3: about a minute on one laptop core for a typical pair.

### 8.4 Dated keys

A dated spend (bip/qop.md section 3.2.1) carries three one-time signatures: the certificate key's, the era key's and the day key's. Day `t` starts at height `T(t) = B0 + 144·t`.

**Each key signs one message.**
- The certificate key at position j signs only `H_QOP/cert(pb || r_b)`, where `pb` and the binder root `r_b` are fixed by the seed and the address. Era key e signs only `H_QOP/era(pd || r_d)`, fixed the same way. Signing is deterministic (section 9), so every release of these signatures, by any device after any number of restores, is the same bytes. Claim 3 then applies to each as to any key that signed once.
- A day key signs transactions, so it needs the rules below.

**Assumptions.**
- D1. The device signs with day t's key only when its own validated height, from headers it checked itself and never above the true tip, is at least T(t) + 6 and below T(t + 1), and only one message, which it may release again as the same bytes: the device records the last day it signed for each address and signs only later days.
- D2. A restore takes its height H, at least its device's validated height, and signs only at days of t0 + 2 or later, where t0 is the day of H. H is at most 144 blocks behind the true tip. The device's check, refusing a tip whose timestamp is more than two hours before the start of the hour the owner states, gives this when the owner's hour is right, nodes keep their rule against headers more than two hours ahead, and fewer than 144 blocks arrive in five hours: about 30 are expected, and 144 has probability about 10^-50, or 3·10^-20 at twice the expected hashrate (analysis/date_bound.py). A device with a clock it trusts uses it instead, and one that can't take headers takes H from its host.
- D3. One signing device holds the seed at a time, and a device whose record of days is rolled back runs the restore rule of D2, as O2 makes a rollback a restore.
- D4. The wallet signs a day key only over coins created at heights up to T(t) − 100, and sweeps every such coin it knows at the address in that transaction, or as many as fit in one standard transaction; the rest wait for a later day.

**Claim 11a.** Under D1 to D3, no day key releases signatures on two different messages.

*Proof.* While a device lives, its days strictly increase (D1), so it never returns to a day it used. Across a restore, let t be any day the lost device signed. It signed with its validated height at least T(t) + 6, and that height was at most the true tip at the moment of the restore, since the device checked the proof of work itself, so t is at most the true day. The restored wallet's tip is at most one day behind (D2), so t0 is at least the true day minus one, and it signs only at t0 + 2 or later, above t. A second live device or a rolled-back record is excluded by D3. The certificate and era keys repeat their one message. ∎

Nothing in the argument reads the address's history. A server that hides spends, shows spent coins as unspent or hides coins can make the restored wallet build a transaction that is invalid or leaves a coin behind, which wastes a day. It can't make a key sign twice.

**Claim 11b (containment, consensus).** Suppose a day key of day t at address q has signed two messages anyway, through a wrong clock, a stale tip or a second device. Then a forgery under it can spend only coins of q created at heights up to T(t) − 100.

*Proof.* The forger must produce a dated spend whose day key is that key. The day index is bound into the key's seed `pk`, its calendar tweak `pd` and its tree position, so presenting it as a different day needs a 2^128 second preimage in QOP/dseed, QOP/leaf or QOP/node (section 3, "Tree positions" and "Forging a position"). With day t fixed, section 5 of the spec rejects any input, or follower of that input, whose coin was created above T(t) − 100. ∎

What the forger can take depends on the honest transaction of day t. If it confirmed, stays confirmed and took every coin of q up to T(t) − 100, there is nothing left. Otherwise the forger can take exactly the coins up to T(t) − 100 it did not move: all of them while it is unconfirmed, and after it confirms those hidden from the wallet or left for a later day under D4. Section 5 also makes a dated spend valid only at height T(t) or above, so in any chain where it is valid its coins are at least 100 blocks deep. Which coins lie within the bound, and whether the honest transaction stays valid, change only through a reorganization more than 100 blocks deep, as for a coinbase output after maturity.

**Multi-target.** Every day, era and certificate key has its own seed: `pk` and `pe` hash `pt`, which is unique to the address (section 3), with the position, era and day, and `pc` hashes the control block's siblings and j, as an ordinary key's seed does. A forgery against many dated keys at once gains nothing, as in section 3.

**What it costs.** A dated spend is 375.25 vB and verifies three signatures. The restored wallet waits until day t0 + 2, one to two days. The span is 2^28 days, about 735,000 years from B0. D2 trusts the owner's hour or the device's clock. A device that takes chain proofs instead of a stream of headers has D1's bound from above only up to a cost: a host that mines headers with the work of 36 blocks at the highest difficulty the device has seen can name a day that hasn't come. Claim 11b bounds the loss if either fails. Claim 11b covers a day key signed twice. It does not cover a second preimage against the certificate or era signature, or against a calendar or binder node a dated spend has shown, which would let a forger attach a day key of its own at a far later day; that is the 2^128 classical and 2^64 quantum cost of any W key left exposed after it signs (qop.md Rationale, "Why 128 bits"), with no deadline.

## 9. A W signature has no free bits

Malicious signing firmware can leak a seed through the free choices in its signatures. Dark Skippy (Fournier, Farrow and Linus, August 2024) does it with the nonces of two Schnorr or ECDSA signatures. The defences in use today, anti-exfil protocols, have the host contribute to the nonce. This section shows that once the host fixes what it asks for, a W signature leaves the device no choice, and that the host can check this from public data.

**Setting.** The host holds the address `q`, the height h and the position j it requests (PSBT_IN_QOP_POSITION, qop-wallet.md section 3), the hash type, and the whole unsigned transaction with every spent output. It computes `m` itself from that transaction, so `m` includes the hash-type byte for every type but 0x04, and for 0x04 is the transaction-wide message over every input and annex. The device returns the control block `c`, `sig`, and for a tree key `path`. The host does not know `c` in advance: E's leaf hash needs P, which stays on the device. It doesn't need to, because q commits to `c`.

**Host check** (qop-wallet.md section 4, rule 5).
1. `c` has leaf version 0xe4 and the depth the address was built with (one sibling for the default [E, W]), and with W's leaf it hashes to q's output key. This fixes `ps`, and for OP_CHECKSIGQOP keys the host already has `pt || C`.
2. `sig` has 266 bytes if the request was 0x00. Otherwise it has 267 and its last byte is the requested type.
3. For a tree key, `path` has length 4 + 16h and begins with be32(j) for the requested j.
4. The signature passes the consensus check of qop.md 3.2 (or `bip/qop-scripts.md` section 1) with the host's own `m`.
5. The counter is the smallest that works: for every k < ctr, read as a big-endian 16-bit number, the digits `H_QOP/digits(ps || rho || m || be16(k))` do not sum to 2040. That costs at most ctr hashes, about 750 on average.

**Claim 9.** Fix q, h, j, the leaf version, the hash type and `m`, for an address whose keys were derived as qop-wallet.md section 1 specifies. A W signature that passes the host check is the honest signature for them, unless the device has found a second preimage of BIP 341's TapLeaf or TapBranch hash, of `H_QOP/key`, `H_QOP/leaf`, `H_QOP/node` or `H_QOP/tree`, or of the chain function F at a fixed target. That is about 2¹²⁸ work classically and 2⁶⁴ with Grover.

The claim is about keys the device didn't choose. A device that builds its own tree can choose both sides of a 16-byte leaf or node hash, so a collision costs it about 2⁶⁴ (see "What is left").

*Proof.* Take a signature (rho′, ctr′, σ′), with `c′` and `path′`, that passes.
- *c and ps.* `c′` must hash with W's leaf to q. A different `c′` would be a second preimage of TapLeaf or TapBranch. So `c′ = c` and `ps` is the honest seed.
- *Tips.* The check recomputes tips′ from σ′ and needs `H_QOP/key(ps || tips′)` to reach the committed content, directly or through the tree. If tips′ ≠ T, the honest chain ends, that is a second preimage of `H_QOP/key` or of a 16-byte leaf, node or tree hash. The tree hashes are tweaked by `pt`, level and position, so every query targets one honest node. So tips′ = T.
- *rho.* Consensus requires rho′ = `H_QOP/salt(ps || T)[0:8]`, the honest rho.
- *ctr.* With rho and `m` fixed, the digits are a fixed function of the counter, and step 5 pins ctr′ to the smallest counter that works, the honest one. So the digits a_i are the honest digits.
- *σ.* For each i, σ′_i chained from a_i to 254 must reach T_i, as the honest σ_i does. Suppose σ′_i ≠ σ_i. Take the first step at which the two chains give the same output. Its two inputs differ and the same step function is applied, so σ′ gives a second preimage of the honest value at that step, a fixed target. Each of the 4,080 steps of a key has its own tweak, so a query hits one target only.
- *path.* j is fixed by step 3. The nodes are fixed by the content check, by the second-preimage argument above.

So every byte is determined. ∎

**What is left.** The signature carries nothing the host didn't already know. The host's own rules close the other ways a response could carry data: it takes only the fields it asked for and builds the witness itself (qop-wallet.md section 4, rule 5). A malicious device keeps these channels.
- *Refusal and failure.* It can sign, refuse, or return something that fails the check, which is about one bit per request. The host sees every one.
- *Timing.* The honest work, the counter search included, is fixed by (key, m). How long the device takes beyond that is its choice, as with any signer.
- *Planted collisions.* A device that builds the tree can generate two keys at a position whose 16-byte leaf hashes collide, about 2⁶⁴ hashes on the device for each address, since pt depends on the address. Both keys reach q, and choosing which one signs carries one bit. The same works at a node. The host can't detect it, and a second device that checks the exported address can't either.
- *Key generation.* A device that generates the seed or the addresses can make them leaky or weak from the start. That is the channel behind Milk Sad and the 2026 Coldcard incident. No signature property addresses it; verifiable seed generation does: seed from dice, with a second device confirming that the same rolls give the same addresses.

**E.** An E signature is ordinary Schnorr: its nonce is a free choice, as in BIP 340, and the device could use it to leak. Anti-exfil protocols that let the host contribute to R (sign-to-contract) work unchanged, since key recovery reads R from the signature like any verifier. A wallet that wants signing with no nonce channel at all spends through W only (qop-wallet.md section 4, rule 6).

**Why this is particular to QOP's W.** In WOTS+C as specified in the SPHINCS+C paper (Hülsing, Kudinov, Ronen and Yogev, 2022), the signer samples the salt, or in the counter variant enumerates the counter. The verifier accepts any value that meets the digit condition. QOP fixes rho by consensus to a hash of the public seed and the chain ends (qop.md 3.2, "Salt"), and the wallet rule fixes ctr, so the host can check both.

## 10. What a W spend gives an attacker who can break secp256k1

**Setting.** The adversary computes the private key of any secp256k1 point it is given. It sees q, every W spend of the address (each with its control block, which holds E's leaf hash h_E, and with its signature and path), and every mempool. It may also know P, from a leak or as a cosigner. It never sees an E control block for the address, since none has left the device (qop.md section 8), so it never sees the gate κ. No leaf in the tree holds a secp256k1 key anyone else knows.

**Claim 10.** Such an adversary produces a valid E spend of q only by
- (a) finding a gate κ* with LeafE(P*, H_QOP/gate(κ*)[0:16]) = h_E for a point P* it can sign for; or
- (b) a second preimage of TapLeaf, TapBranch or QOP/sib at q, about 2²⁵⁶ classically and 2¹²⁸ with Grover.

Knowing P, (a) is a search over κ: each guess names P inside the leaf hash, so it tests one address only, at probability 2⁻¹²⁸ per query, about 2¹²⁸ work classically and 2⁶⁴ with Grover. Not knowing P, (a) also needs P*: with P* ≠ P it is a TapLeaf preimage of h_E, 2²⁵⁶ and 2¹²⁸.

*Proof.* An E spend is accepted when the recovered key P* and the gate's hash g* = H_QOP/gate(κ*)[0:16] satisfy Root(LeafE(P*, g*), path*) = q. With the oracle the adversary can make any P* it likes sign, so the signature is no obstacle and the leaf is the only one. If the path reaches q through the honest nodes, LeafE(P*, g*) must equal h_E, since a different leaf with the same siblings reaching q is a TapBranch second preimage. LeafE(P*, g*) = h_E with (P*, g*) ≠ (P, g) is a TapLeaf second preimage of h_E. With (P*, g*) = (P, g), the adversary has found a κ* whose gate hash is g: g appears nowhere but inside h_E and the challenge of an E spend, so it has to be found by testing candidates against h_E, which is (a). A different path reaching q is a second preimage along it, as in case A of section 2. ∎

With Claim 3, a W spend in flight can be neither forged through W nor raced through E, whether or not P is known.

**After an E spend.** The control block shows κ, and the signature gives P. From then on an adversary with the oracle spends through E at will. That is why an E-exposed address is retired (qop.md section 8).

**Against a hardened two-leaf P2MR tree.** In [<P> OP_CHECKSIG, hash-based leaf] with P secret, a spend through the hash-based leaf shows the Schnorr leaf's hash, and a Schnorr spend needs P, a preimage of that hash: the same 2²⁵⁶ and 2¹²⁸ as Claim 10 without P. Once P is known, the tree is open as soon as its hash-based leaf has been spent, and Claim 10 has no counterpart. A secret 32-byte salt node beside the Schnorr leaf restores one, at 82.75 vB per Schnorr spend against E's 66.00.

## Open items before these count as done
1. Done: the two-signature cost is now in section 3, with a median of 2²⁹.
2. Done: the E reduction is now in section 2, with its simulation conflicts counted and the many-address case.
3. Done for MuSig2: section 7 maps the proof onto the recovery challenge, qop-wallet.md section 7 has the signing and partial-verification rules, and reference/python/group_e.py with group_vectors.json shows that they produce valid E spends. The check uses both y parities and rejects unchanged BIP 327 signing. For FROST the mapping argument is the same. qop-wallet.md section 7 has the signing and share-verification rules. reference/python/group_frost.py reproduces RFC 9591's published secp256k1 vector, and with frost_vectors.json it shows that threshold signing produces valid E spends, with both parities of R and of the group key.
4. Done 2026-12-13: a fresh reviewer checked sections 1 to 6 against the spec alone. Draft 2 takes in every finding: the overstated domain claim and the stale 52, the forking bound (about 2⁸⁵) against the cited tight models, the many-address wording, the label on case (ii), the rho trade-off, the wrong factor of h, the follower hypotheses, the cache lifetime and the shared cache domain.
