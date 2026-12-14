//! Transaction parsing (segwit and legacy serialization) and helpers.

#[derive(Clone, Debug)]
pub struct TxIn {
    pub prev_txid: [u8; 32],
    pub vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct TxOut {
    pub amount: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Tx {
    pub version: i32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub locktime: u32,
}

#[derive(Clone, Debug)]
pub struct SpentOutput {
    pub amount: u64,
    pub script_pubkey: Vec<u8>,
    /// Creation height of the coin (a mempool coin counts as the next block's height), for the dated-spend rule of
    /// spec section 5. None: that rule is not checked.
    pub height: Option<u32>,
}

pub fn compact_size(n: usize) -> Vec<u8> {
    let n = n as u64;
    if n < 0xfd {
        vec![n as u8]
    } else if n <= 0xffff {
        let mut v = vec![0xfd];
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v
    } else if n <= 0xffff_ffff {
        let mut v = vec![0xfe];
        v.extend_from_slice(&(n as u32).to_le_bytes());
        v
    } else {
        let mut v = vec![0xff];
        v.extend_from_slice(&n.to_le_bytes());
        v
    }
}

/// ser(x) = compact_size(len) || x
pub fn ser(x: &[u8]) -> Vec<u8> {
    let mut v = compact_size(x.len());
    v.extend_from_slice(x);
    v
}

/// Serialized size of a witness stack (item count plus every ser(item)).
pub fn witness_size(w: &[Vec<u8>]) -> usize {
    compact_size(w.len()).len() + w.iter().map(|i| ser(i).len()).sum::<usize>()
}

struct Rd<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.b.len() - self.i < n {
            return Err("unexpected end of transaction".into());
        }
        let s = &self.b[self.i..self.i + n];
        self.i += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn cs(&mut self) -> Result<usize, String> {
        let v = match self.u8()? {
            0xfd => u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as u64,
            0xfe => self.u32()? as u64,
            0xff => self.u64()?,
            n => n as u64,
        };
        if v > 0x0200_0000 {
            return Err("compact size too large".into());
        }
        Ok(v as usize)
    }
    fn var(&mut self) -> Result<Vec<u8>, String> {
        let n = self.cs()?;
        Ok(self.take(n)?.to_vec())
    }
}

impl Tx {
    pub fn parse(b: &[u8]) -> Result<Tx, String> {
        let mut r = Rd { b, i: 0 };
        let version = r.u32()? as i32;
        let mut segwit = false;
        if b.len() > r.i + 1 && b[r.i] == 0x00 && b[r.i + 1] == 0x01 {
            segwit = true;
            r.i += 2;
        }
        let nin = r.cs()?;
        let mut inputs = Vec::new();
        for _ in 0..nin {
            let mut prev_txid = [0u8; 32];
            prev_txid.copy_from_slice(r.take(32)?);
            let vout = r.u32()?;
            let script_sig = r.var()?;
            let sequence = r.u32()?;
            inputs.push(TxIn { prev_txid, vout, script_sig, sequence, witness: vec![] });
        }
        let nout = r.cs()?;
        let mut outputs = Vec::new();
        for _ in 0..nout {
            let amount = r.u64()?;
            let script_pubkey = r.var()?;
            outputs.push(TxOut { amount, script_pubkey });
        }
        if segwit {
            for inp in inputs.iter_mut() {
                let n = r.cs()?;
                for _ in 0..n {
                    inp.witness.push(r.var()?);
                }
            }
        }
        let locktime = r.u32()?;
        if r.i != b.len() {
            return Err("trailing bytes after transaction".into());
        }
        Ok(Tx { version, inputs, outputs, locktime })
    }

    pub fn output_bytes(o: &TxOut) -> Vec<u8> {
        let mut v = o.amount.to_le_bytes().to_vec();
        v.extend_from_slice(&ser(&o.script_pubkey));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple() {
        // 1-in 1-out segwit tx with a two-item witness
        let mut b = vec![2, 0, 0, 0, 0, 1, 1];
        b.extend_from_slice(&[7u8; 32]);
        b.extend_from_slice(&[1, 0, 0, 0, 0, 0xfd, 0xff, 0xff, 0xff]);
        b.push(1);
        b.extend_from_slice(&[5, 0, 0, 0, 0, 0, 0, 0, 2, 0x51, 0x52]);
        b.extend_from_slice(&[2, 1, 0xaa, 0, 9, 0, 0, 0]);
        let tx = Tx::parse(&b[..b.len() - 4]).unwrap_err();
        let _ = tx;
        let tx = Tx::parse(&b).unwrap();
        assert_eq!(tx.version, 2);
        assert_eq!(tx.inputs[0].vout, 1);
        assert_eq!(tx.inputs[0].witness, vec![vec![0xaa], vec![]]);
        assert_eq!(tx.locktime, 9);
        assert_eq!(tx.outputs[0].script_pubkey, vec![0x51, 0x52]);
        assert_eq!(witness_size(&tx.inputs[0].witness), 1 + 2 + 1);
    }
}
