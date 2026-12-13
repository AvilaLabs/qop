//! BIP 342 tapscript interpreter subset, with OP_CHECKSIGQOP for v3 leaves.

use crate::qop::{parse_path, qtag, split_sig, tree_content, w_recover};
use crate::secp::schnorr_verify;
use crate::ripemd160::ripemd160;
use crate::sha1::sha1;
use crate::sha256::sha256;
use crate::sighash::TxCtx;

pub const MAX_ELEM: usize = 520;
pub const MAX_STACK: usize = 1000;

pub enum Outcome {
    Ok,
    Fail(String),
    Unsupported(String),
}

enum Err {
    Fail(String),
    Unsup(String),
}

fn fail<T>(s: &str) -> Result<T, Err> {
    Err(Err::Fail(s.to_string()))
}

impl From<String> for Err {
    fn from(s: String) -> Err {
        Err::Fail(s)
    }
}

pub struct Env<'a> {
    pub ctx: &'a TxCtx<'a>,
    pub idx: usize,
    pub leaf_hash: [u8; 32],
    pub budget: i64,
}

fn cast_bool(b: &[u8]) -> bool {
    for (i, &x) in b.iter().enumerate() {
        if x != 0 {
            return !(i == b.len() - 1 && x == 0x80);
        }
    }
    false
}

fn num_decode(b: &[u8], max: usize) -> Result<i64, Err> {
    if b.len() > max {
        return fail("script number too long");
    }
    if b.is_empty() {
        return Ok(0);
    }
    let mut v: i64 = 0;
    for (i, &x) in b.iter().enumerate() {
        v |= (x as i64) << (8 * i);
    }
    let last = b[b.len() - 1];
    if last & 0x80 != 0 {
        v &= !(0x80i64 << (8 * (b.len() - 1)));
        v = -v;
    }
    Ok(v)
}

fn num_encode(n: i64) -> Vec<u8> {
    if n == 0 {
        return vec![];
    }
    let neg = n < 0;
    let mut a = n.unsigned_abs();
    let mut out = vec![];
    while a > 0 {
        out.push((a & 0xff) as u8);
        a >>= 8;
    }
    if out.last().unwrap() & 0x80 != 0 {
        out.push(if neg { 0x80 } else { 0 });
    } else if neg {
        *out.last_mut().unwrap() |= 0x80;
    }
    out
}

fn is_success(op: u8, scripts: bool) -> bool {
    matches!(op, 80 | 98 | 126..=129 | 131..=134 | 137..=138 | 141..=142 | 149..=153)
        || (187..=254).contains(&op) && (op != 0xbb || !scripts)
}

type Op<'a> = (u8, Option<&'a [u8]>);

fn get_op<'a>(s: &'a [u8], pc: &mut usize) -> Result<Op<'a>, ()> {
    let op = s[*pc];
    *pc += 1;
    if op > 0x4e {
        return Ok((op, None));
    }
    let n = match op {
        0 => 0usize,
        1..=75 => op as usize,
        0x4c..=0x4e => {
            let w = match op {
                0x4c => 1,
                0x4d => 2,
                _ => 4,
            };
            if s.len() - *pc < w {
                return Err(());
            }
            let mut n = 0usize;
            for i in 0..w {
                n |= (s[*pc + i] as usize) << (8 * i);
            }
            *pc += w;
            n
        }
        _ => unreachable!(),
    };
    if s.len() - *pc < n {
        return Err(());
    }
    let d = &s[*pc..*pc + n];
    *pc += n;
    Ok((op, Some(d)))
}

/// BIP 342 OP_SUCCESS pre-scan. Ok(true) means validation succeeds outright.
fn prescan(script: &[u8], scripts: bool) -> Result<bool, String> {
    let mut pc = 0;
    while pc < script.len() {
        let (op, _) = get_op(script, &mut pc).map_err(|_| "truncated push in script".to_string())?;
        if is_success(op, scripts) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn run(env: &mut Env, script: &[u8], stack: Vec<Vec<u8>>) -> Outcome {
    match prescan(script, env.ctx.scripts) {
        Err(e) => return Outcome::Fail(e),
        Ok(true) => return Outcome::Ok,
        Ok(false) => {}
    }
    match exec(env, script, stack) {
        Ok(()) => Outcome::Ok,
        Err(Err::Fail(s)) => Outcome::Fail(s),
        Err(Err::Unsup(s)) => Outcome::Unsupported(s),
    }
}

fn pop(st: &mut Vec<Vec<u8>>) -> Result<Vec<u8>, Err> {
    st.pop().ok_or_else(|| Err::Fail("stack underflow".into()))
}

fn top(st: &[Vec<u8>], depth: usize) -> Result<&Vec<u8>, Err> {
    if st.len() <= depth {
        return fail("stack underflow");
    }
    Ok(&st[st.len() - 1 - depth])
}

fn b2v(b: bool) -> Vec<u8> {
    if b {
        vec![1]
    } else {
        vec![]
    }
}

fn check_sig(env: &mut Env, sig: &[u8], pk: &[u8], codesep: u32) -> Result<bool, Err> {
    if pk.is_empty() {
        return fail("empty public key");
    }
    if !sig.is_empty() {
        env.budget -= 50;
        if env.budget < 0 {
            return fail("validation weight budget exceeded");
        }
    }
    if pk.len() != 32 {
        // unknown public key type: succeeds iff the signature is non-empty
        return Ok(!sig.is_empty());
    }
    if sig.is_empty() {
        return Ok(false);
    }
    let (body, ht) = split_sig(sig, 64)?;
    let m = env.ctx.sighash(env.idx, ht, Some((&env.leaf_hash, codesep)))?;
    let pkb: [u8; 32] = pk.try_into().unwrap();
    let sb: [u8; 64] = body.try_into().unwrap();
    if schnorr_verify(&m, &pkb, &sb) {
        Ok(true)
    } else {
        fail("invalid Schnorr signature")
    }
}

fn op_checksigqop(env: &mut Env, st: &mut Vec<Vec<u8>>, codesep: u32) -> Result<(), Err> {
    if st.len() < 3 {
        return fail("OP_CHECKSIGQOP needs three items");
    }
    let n = st.len();
    if st[n - 1].len() != 48 {
        return fail("OP_CHECKSIGQOP pubkey not 48 bytes");
    }
    if st[n - 3].is_empty() {
        if !st[n - 2].is_empty() {
            return fail("OP_CHECKSIGQOP empty signature with a non-empty path");
        }
        st.truncate(n - 3);
        st.push(vec![]);
        return Ok(());
    }
    env.budget -= 315 + (st[n - 2].len() / 4) as i64;
    if env.budget < 0 {
        return fail("validation weight budget exceeded");
    }
    let (pubkey, path, sig) = (st[n - 1].clone(), st[n - 2].clone(), st[n - 3].clone());
    let (body, ht) = split_sig(&sig, 266)?;
    if ht == 0x04 {
        return fail("hash type 0x04 not allowed in OP_CHECKSIGQOP");
    }
    let m = env.ctx.sighash(env.idx, ht, Some((&env.leaf_hash, codesep)))?;
    let pt = &pubkey[..16];
    let c = &pubkey[16..];
    if path.is_empty() {
        let k = w_recover(pt, body, &m)?;
        if k[..] != *c {
            return fail("OP_CHECKSIGQOP key mismatch");
        }
    } else {
        let (j, h) = parse_path(&path)?;
        let ps = qtag("seed", &[pt, &j.to_be_bytes()]);
        let k = w_recover(&ps[..16], body, &m)?;
        let content = tree_content(pt, j, h, &path, &k);
        if content[..] != *c {
            return fail("OP_CHECKSIGQOP tree key mismatch");
        }
    }
    st.truncate(n - 3);
    st.push(vec![1]);
    Ok(())
}

fn exec(env: &mut Env, script: &[u8], mut st: Vec<Vec<u8>>) -> Result<(), Err> {
    let mut alt: Vec<Vec<u8>> = vec![];
    let mut vf: Vec<bool> = vec![];
    let mut pc = 0usize;
    let mut opos: u32 = 0;
    let mut codesep: u32 = 0xFFFF_FFFF;
    for it in &st {
        if it.len() > MAX_ELEM {
            return fail("initial stack item over 520 bytes");
        }
    }
    if st.len() > MAX_STACK {
        return fail("initial stack too large");
    }
    while pc < script.len() {
        let (op, data) = match get_op(script, &mut pc) {
            Ok(x) => x,
            Err(()) => return fail("truncated push"),
        };
        if let Some(d) = data {
            if d.len() > MAX_ELEM {
                return fail("push over 520 bytes");
            }
        }
        let exec_on = !vf.contains(&false);
        if let Some(d) = data {
            if exec_on {
                st.push(d.to_vec());
            }
        } else if exec_on || (0x63..=0x68).contains(&op) {
            match op {
                0x4f => st.push(vec![0x81]),
                0x51..=0x60 => st.push(vec![op - 0x50]),
                0x61 => {}
                0x63 | 0x64 => {
                    let mut v = false;
                    if exec_on {
                        let t = pop(&mut st)?;
                        if t.len() > 1 || (t.len() == 1 && t[0] != 1) {
                            return fail("OP_IF argument not minimal");
                        }
                        v = t.len() == 1;
                        if op == 0x64 {
                            v = !v;
                        }
                    }
                    vf.push(v);
                }
                0x65 | 0x66 => return fail("OP_VERIF/OP_VERNOTIF"),
                0x67 => match vf.last_mut() {
                    Some(v) => *v = !*v,
                    None => return fail("OP_ELSE without OP_IF"),
                },
                0x68 => {
                    if vf.pop().is_none() {
                        return fail("OP_ENDIF without OP_IF");
                    }
                }
                0x69 => {
                    let t = pop(&mut st)?;
                    if !cast_bool(&t) {
                        return fail("OP_VERIFY failed");
                    }
                }
                0x6a => return fail("OP_RETURN"),
                0x6b => {
                    let t = pop(&mut st)?;
                    alt.push(t);
                }
                0x6c => match alt.pop() {
                    Some(t) => st.push(t),
                    None => return fail("altstack underflow"),
                },
                0x6d => {
                    pop(&mut st)?;
                    pop(&mut st)?;
                }
                0x6e => {
                    let a = top(&st, 1)?.clone();
                    let b = top(&st, 0)?.clone();
                    st.push(a);
                    st.push(b);
                }
                0x6f => {
                    let a = top(&st, 2)?.clone();
                    let b = top(&st, 1)?.clone();
                    let c = top(&st, 0)?.clone();
                    st.push(a);
                    st.push(b);
                    st.push(c);
                }
                0x70 => {
                    let a = top(&st, 3)?.clone();
                    let b = top(&st, 2)?.clone();
                    st.push(a);
                    st.push(b);
                }
                0x71 => {
                    top(&st, 5)?;
                    let n = st.len();
                    let a = st.remove(n - 6);
                    let b = st.remove(n - 6);
                    st.push(a);
                    st.push(b);
                }
                0x72 => {
                    top(&st, 3)?;
                    let n = st.len();
                    st.swap(n - 4, n - 2);
                    st.swap(n - 3, n - 1);
                }
                0x73 => {
                    let t = top(&st, 0)?.clone();
                    if cast_bool(&t) {
                        st.push(t);
                    }
                }
                0x74 => st.push(num_encode(st.len() as i64)),
                0x75 => {
                    pop(&mut st)?;
                }
                0x76 => {
                    let t = top(&st, 0)?.clone();
                    st.push(t);
                }
                0x77 => {
                    top(&st, 1)?;
                    let n = st.len();
                    st.remove(n - 2);
                }
                0x78 => {
                    let t = top(&st, 1)?.clone();
                    st.push(t);
                }
                0x79 | 0x7a => {
                    let n = num_decode(&pop(&mut st)?, 4)?;
                    if n < 0 || n as usize >= st.len() {
                        return fail("OP_PICK/OP_ROLL out of range");
                    }
                    let i = st.len() - 1 - n as usize;
                    let v = if op == 0x7a { st.remove(i) } else { st[i].clone() };
                    st.push(v);
                }
                0x7b => {
                    top(&st, 2)?;
                    let n = st.len();
                    let v = st.remove(n - 3);
                    st.push(v);
                }
                0x7c => {
                    top(&st, 1)?;
                    let n = st.len();
                    st.swap(n - 2, n - 1);
                }
                0x7d => {
                    top(&st, 1)?;
                    let t = st[st.len() - 1].clone();
                    let n = st.len();
                    st.insert(n - 2, t);
                }
                0x82 => {
                    let l = top(&st, 0)?.len();
                    st.push(num_encode(l as i64));
                }
                0x87 | 0x88 => {
                    let b = pop(&mut st)?;
                    let a = pop(&mut st)?;
                    let eq = a == b;
                    if op == 0x88 {
                        if !eq {
                            return fail("OP_EQUALVERIFY failed");
                        }
                    } else {
                        st.push(b2v(eq));
                    }
                }
                0x8b | 0x8c | 0x8f | 0x90 | 0x91 | 0x92 => {
                    let a = num_decode(&pop(&mut st)?, 4)?;
                    let r = match op {
                        0x8b => a + 1,
                        0x8c => a - 1,
                        0x8f => -a,
                        0x90 => a.abs(),
                        0x91 => (a == 0) as i64,
                        _ => (a != 0) as i64,
                    };
                    st.push(num_encode(r));
                }
                0x93 | 0x94 | 0x9a..=0xa4 => {
                    let b = num_decode(&pop(&mut st)?, 4)?;
                    let a = num_decode(&pop(&mut st)?, 4)?;
                    let r = match op {
                        0x93 => a + b,
                        0x94 => a - b,
                        0x9a => (a != 0 && b != 0) as i64,
                        0x9b => (a != 0 || b != 0) as i64,
                        0x9c => (a == b) as i64,
                        0x9d => {
                            if a != b {
                                return fail("OP_NUMEQUALVERIFY failed");
                            }
                            -1
                        }
                        0x9e => (a != b) as i64,
                        0x9f => (a < b) as i64,
                        0xa0 => (a > b) as i64,
                        0xa1 => (a <= b) as i64,
                        0xa2 => (a >= b) as i64,
                        0xa3 => a.min(b),
                        _ => a.max(b),
                    };
                    if op != 0x9d {
                        st.push(num_encode(r));
                    }
                }
                0xa5 => {
                    let mx = num_decode(&pop(&mut st)?, 4)?;
                    let mn = num_decode(&pop(&mut st)?, 4)?;
                    let x = num_decode(&pop(&mut st)?, 4)?;
                    st.push(b2v(mn <= x && x < mx));
                }
                0xa6 => {
                    let t = pop(&mut st)?;
                    st.push(ripemd160(&t).to_vec());
                }
                0xa7 => {
                    let t = pop(&mut st)?;
                    st.push(sha1(&t).to_vec());
                }
                0xa9 => {
                    let t = pop(&mut st)?;
                    st.push(ripemd160(&sha256(&t)).to_vec());
                }
                0xb0 | 0xb3..=0xb9 => {}
                0xa8 => {
                    let t = pop(&mut st)?;
                    st.push(sha256(&t).to_vec());
                }
                0xaa => {
                    let t = pop(&mut st)?;
                    st.push(sha256(&sha256(&t)).to_vec());
                }
                0xab => codesep = opos,
                0xac | 0xad => {
                    let pk = pop(&mut st)?;
                    let sig = pop(&mut st)?;
                    let ok = check_sig(env, &sig, &pk, codesep)?;
                    if op == 0xad {
                        if !ok {
                            return fail("OP_CHECKSIGVERIFY failed");
                        }
                    } else {
                        st.push(b2v(ok));
                    }
                }
                0xba => {
                    let pk = pop(&mut st)?;
                    let n = num_decode(&pop(&mut st)?, 4)?;
                    let sig = pop(&mut st)?;
                    let ok = check_sig(env, &sig, &pk, codesep)?;
                    st.push(num_encode(n + ok as i64));
                }
                0xbb => op_checksigqop(env, &mut st, codesep)?,
                0xb1 => {
                    let n = num_decode(top(&st, 0)?, 5)?;
                    if n < 0 {
                        return fail("negative locktime");
                    }
                    let lt = env.ctx.tx.locktime as i64;
                    if (lt < 500_000_000) != (n < 500_000_000) || n > lt {
                        return fail("locktime not satisfied");
                    }
                    if env.ctx.tx.inputs[env.idx].sequence == 0xffff_ffff {
                        return fail("input sequence is final");
                    }
                }
                0xb2 => {
                    let n = num_decode(top(&st, 0)?, 5)?;
                    if n < 0 {
                        return fail("negative sequence");
                    }
                    if n & (1 << 31) == 0 {
                        let tx = env.ctx.tx;
                        let seq = tx.inputs[env.idx].sequence as i64;
                        if (tx.version as u32) < 2 || seq & (1 << 31) != 0 {
                            return fail("relative locktime not satisfied (version/disable flag)");
                        }
                        let mask: i64 = (1 << 22) | 0xffff;
                        let (a, b) = (seq & mask, n & mask);
                        let tf: i64 = 1 << 22;
                        if (a < tf) != (b < tf) || b > a {
                            return fail("relative locktime not satisfied");
                        }
                    }
                }
                0xae | 0xaf => return fail("OP_CHECKMULTISIG disabled in tapscript"),
                0xff => return fail("OP_INVALIDOPCODE"),
                _ => return Err(Err::Unsup(format!("unsupported opcode 0x{:02x}", op))),
            }
        }
        if st.len() + alt.len() > MAX_STACK {
            return fail("stack size limit exceeded");
        }
        opos += 1;
    }
    if !vf.is_empty() {
        return fail("unbalanced conditional");
    }
    if st.len() != 1 || !cast_bool(&st[0]) {
        return fail("script did not leave a single true item");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        for n in [0i64, 1, -1, 127, 128, -128, 255, 256, -32768, 2147483647, -2147483647] {
            assert_eq!(num_decode(&num_encode(n), 5).ok(), Some(n), "{n}");
        }
        assert_eq!(num_encode(128), vec![0x80, 0x00]);
        assert_eq!(num_encode(-1), vec![0x81]);
        assert!(!cast_bool(&[0x80]));
        assert!(cast_bool(&[0x00, 0x01]));
    }

    #[test]
    fn prescan_rules() {
        assert_eq!(prescan(&[0x51, 0x50, 0xb0], true), Ok(true));
        assert_eq!(prescan(&[0x51, 0xbb], true), Ok(false));
        assert_eq!(prescan(&[0x51, 0xbb], false), Ok(true));
        assert_eq!(prescan(&[0xbc], true), Ok(true));
        assert_eq!(prescan(&[0x4c], true).is_err(), true);
        assert_eq!(prescan(&[0x50, 0x4c], true), Ok(true));
        assert_eq!(prescan(&[0x01], true).is_err(), true);
    }
}
