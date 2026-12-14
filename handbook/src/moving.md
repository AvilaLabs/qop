# Moving a wallet over

Say you hold bitcoin on a hardware wallet today, at native SegWit or Taproot addresses, and QOP has been active for a while. Here is what moving over looks like.

1. Update the device's firmware and the app you pair it with, once both support QOP.
2. In the app, add a QOP account. The device derives it from the seed it already holds, so there are no new words to write down. Your 24 words now cover both the old addresses and the new ones.
3. Send your coins from the old account to an address of the new one. That's an ordinary payment to yourself, one transaction or a few, at today's fees. The old account is empty afterwards.
4. Keep using the wallet as before. Receiving and sending look the same. The app shows QOP addresses, which start `bc1r` where Taproot's start `bc1p`, and the device signs through E unless you've told it otherwise.

From step 3 on, coins at rest are out of a quantum computer's reach. The one setting worth knowing about is W only. A wallet set to W only signs every spend with the one-time key, about 60 vB more each time, so even a break nobody has announced can't touch a spend in flight. For a cold wallet that moves a few times a year, that's a few cents. Otherwise the app switches to W on its own when a break is near, and nothing else changes.

If the device is lost, you restore the 24 words on a new one as you would today. The new wallet finds your coins and moves each address's coins once to fresh addresses: an ordinary spend through E before a break, or a dated spend at 375.25 vB after one. Then it carries on as before.

A multisig moves the same way, with one difference. Its post-quantum path is a script using the opcode of [Scripts, multisig and Lightning](scripts.md): 225 vB for a 2-of-3 with two signing. Its cheaper everyday path is Schnorr, and there the gate needs a little care. Anyone who holds the multisig's descriptor, a coordinator or a collaborative-custody service for instance, can compute its Schnorr keys after a break. If the group signs as one key in E, with MuSig2 or FROST, the gate is yours alone: only the member who finishes a spend needs it, the others sign without it, and the spend is about 70 vB, since a group address puts E beside its script leaf. If it signs with an ordinary Schnorr multisig script, the script also asks for a 32-byte secret from your seed, 18 vB more per spend. Either way the service holds the descriptor and still can't open the address. A multisig also keeps the backup file it needs today, which for QOP includes the positions its script keys have reached.
