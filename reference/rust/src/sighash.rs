//! BIP 341 signature messages (ext_flag 0 and 1) and the QOP transaction-wide
//! message (hash type 0x04).

use crate::sha256::{sha256, tagged_hash};
use crate::tx::{ser, SpentOutput, Tx};

/// BIP 341 annex rule: at least two items and the last starts with 0x50.
pub fn annex_of(witness: &[Vec<u8>]) -> Option<&Vec<u8>> {
    if witness.len() >= 2 {
        let last = witness.last().unwrap();
        if last.first() == Some(&0x50) {
            return Some(last);
        }
    }
    None
}

/// Exactly `OP_<ver> <32 bytes>`; returns the program.
pub fn program_of(spk: &[u8], ver: u8) -> Option<&[u8]> {
    if spk.len() == 34 && spk[0] == 0x50 + ver && spk[1] == 0x20 {
        Some(&spk[2..])
    } else {
        None
    }
}

pub struct TxCtx<'a> {
    pub tx: &'a Tx,
    pub spent: &'a [SpentOutput],
    sha_prevouts: [u8; 32],
    sha_amounts: [u8; 32],
    sha_spks: [u8; 32],
    sha_sequences: [u8; 32],
    sha_outputs: [u8; 32],
    pub sha_annexes: [u8; 32],
    pub txwide: [u8; 32],
    /// Part 2 (OP_CHECKSIGQOP) active; false means 0xbb is OP_SUCCESS187 like any other unassigned opcode.
    pub scripts: bool,
}

impl<'a> TxCtx<'a> {
    /// Part 1 only (`false`) or both parts (`true`, the default of `new`).
    pub fn with_scripts(mut self, scripts: bool) -> TxCtx<'a> {
        self.scripts = scripts;
        self
    }

    pub fn new(tx: &'a Tx, spent: &'a [SpentOutput]) -> TxCtx<'a> {
        let mut prevouts = Vec::new();
        let mut amounts = Vec::new();
        let mut spks = Vec::new();
        let mut seqs = Vec::new();
        let mut annexes = Vec::new();
        for (i, inp) in tx.inputs.iter().enumerate() {
            prevouts.extend_from_slice(&inp.prev_txid);
            prevouts.extend_from_slice(&inp.vout.to_le_bytes());
            amounts.extend_from_slice(&spent[i].amount.to_le_bytes());
            spks.extend_from_slice(&ser(&spent[i].script_pubkey));
            seqs.extend_from_slice(&inp.sequence.to_le_bytes());
            let spk = &spent[i].script_pubkey;
            let v1or3 = program_of(spk, 1).is_some() || program_of(spk, 3).is_some();
            match (v1or3, annex_of(&inp.witness)) {
                (true, Some(a)) => {
                    annexes.push(0x01);
                    annexes.extend_from_slice(&sha256(&ser(a)));
                }
                _ => annexes.push(0x00),
            }
        }
        let mut outs = Vec::new();
        for o in &tx.outputs {
            outs.extend_from_slice(&Tx::output_bytes(o));
        }
        let sha_prevouts = sha256(&prevouts);
        let sha_amounts = sha256(&amounts);
        let sha_spks = sha256(&spks);
        let sha_sequences = sha256(&seqs);
        let sha_outputs = sha256(&outs);
        let sha_annexes = sha256(&annexes);
        let txwide = tagged_hash(
            "QOP/txwide",
            &[
                &tx.version.to_le_bytes(),
                &tx.locktime.to_le_bytes(),
                &sha_prevouts,
                &sha_amounts,
                &sha_spks,
                &sha_sequences,
                &sha_outputs,
                &sha_annexes,
            ],
        );
        TxCtx { tx, spent, sha_prevouts, sha_amounts, sha_spks, sha_sequences, sha_outputs, sha_annexes, txwide, scripts: true }
    }

    /// BIP 341 signature hash. `ext` is None for the key-path message
    /// (ext_flag 0) or Some((tapleaf_hash, codesep_pos)) for ext_flag 1.
    pub fn sighash(&self, idx: usize, ht: u8, ext: Option<(&[u8; 32], u32)>) -> Result<[u8; 32], String> {
        if !(ht <= 3 || (0x81..=0x83).contains(&ht)) {
            return Err(format!("undefined hash type 0x{:02x}", ht));
        }
        let out_type = if ht == 0 { 1 } else { ht & 3 };
        let acp = ht & 0x80 != 0;
        let tx = self.tx;
        let mut m: Vec<u8> = vec![0x00, ht];
        m.extend_from_slice(&tx.version.to_le_bytes());
        m.extend_from_slice(&tx.locktime.to_le_bytes());
        if !acp {
            m.extend_from_slice(&self.sha_prevouts);
            m.extend_from_slice(&self.sha_amounts);
            m.extend_from_slice(&self.sha_spks);
            m.extend_from_slice(&self.sha_sequences);
        }
        if out_type != 2 && out_type != 3 {
            m.extend_from_slice(&self.sha_outputs);
        }
        let annex = annex_of(&tx.inputs[idx].witness);
        m.push(if ext.is_some() { 2 } else { 0 } + annex.is_some() as u8);
        if acp {
            let inp = &tx.inputs[idx];
            m.extend_from_slice(&inp.prev_txid);
            m.extend_from_slice(&inp.vout.to_le_bytes());
            m.extend_from_slice(&self.spent[idx].amount.to_le_bytes());
            m.extend_from_slice(&ser(&self.spent[idx].script_pubkey));
            m.extend_from_slice(&inp.sequence.to_le_bytes());
        } else {
            m.extend_from_slice(&(idx as u32).to_le_bytes());
        }
        if let Some(a) = annex {
            m.extend_from_slice(&sha256(&ser(a)));
        }
        if out_type == 3 {
            let o = tx
                .outputs
                .get(idx)
                .ok_or_else(|| "SIGHASH_SINGLE without matching output".to_string())?;
            m.extend_from_slice(&sha256(&Tx::output_bytes(o)));
        }
        if let Some((leaf, cs)) = ext {
            m.extend_from_slice(leaf);
            m.push(0x00);
            m.extend_from_slice(&cs.to_le_bytes());
        }
        Ok(tagged_hash("TapSighash", &[&m]))
    }
}

/// H_TapLeaf(v || ser(content))
pub fn tapleaf_hash(v: u8, content: &[u8]) -> [u8; 32] {
    tagged_hash("TapLeaf", &[&[v], &ser(content)])
}

pub fn tapbranch_hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    if a <= b {
        tagged_hash("TapBranch", &[a, b])
    } else {
        tagged_hash("TapBranch", &[b, a])
    }
}
