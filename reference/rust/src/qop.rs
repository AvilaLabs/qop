//! QOP leaf checks: E (0xe2, Schnorr with key recovery) and W (0xe4,
//! hash-based one-time key), shared by spends and OP_CHECKSIGQOP.

use crate::secp::{compress, fn_, generator, lift_x, point_add, point_mul};
use crate::sha256::{sha256_parts, tagged_hash};
use crate::tx::ser;
use crate::u256::U256;

pub fn qtag(name: &str, parts: &[&[u8]]) -> [u8; 32] {
    tagged_hash(&format!("QOP/{}", name), parts)
}

/// Split an optional trailing hash-type byte off a signature whose base
/// length is `base` (64 for E, 266 for W). Returns (body, hash type).
pub fn split_sig(sig: &[u8], base: usize) -> Result<(&[u8], u8), String> {
    if sig.len() == base {
        Ok((sig, 0x00))
    } else if sig.len() == base + 1 {
        let ht = sig[base];
        if ht == 0x00 {
            Err("65-byte-form signature with hash type 0x00".into())
        } else {
            Ok((&sig[..base], ht))
        }
    } else {
        Err(format!("bad signature length {}", sig.len()))
    }
}

/// E recovery: returns the 33-byte compressed key P = e^-1 (sG - R).
pub fn recover_e(ctrl: &[u8], sig64: &[u8], m: &[u8; 32]) -> Result<[u8; 33], String> {
    let n = fn_();
    let rx = U256::from_be_bytes(&sig64[..32]);
    let r = lift_x(&rx).ok_or("R_x is not a curve x-coordinate")?;
    let s = U256::from_be_bytes(&sig64[32..64]);
    if s >= n.m {
        return Err("s >= n".into());
    }
    let e = n.reduce(&U256::from_be_bytes(&qtag("challenge", &[&sig64[..32], &ser(ctrl), m])));
    if e.is_zero() {
        return Err("e = 0".into());
    }
    let einv = n.inv(&e);
    // P = (e^-1 s) G + (-e^-1) R
    let a = point_mul(&n.mul(&einv, &s), &generator());
    let b = point_mul(&n.neg(&einv), &Some(r));
    match point_add(&a, &b) {
        None => Err("recovered key is the point at infinity".into()),
        Some(p) => Ok(compress(&p)),
    }
}

/// Parse a tree path be32(j) || N_1..N_h. Returns (j, h).
pub fn parse_path(path: &[u8]) -> Result<(u32, usize), String> {
    if path.len() < 4 + 16 || !(path.len() - 4).is_multiple_of(16) {
        return Err("bad path length".into());
    }
    let h = (path.len() - 4) / 16;
    if h > 24 {
        return Err("path height > 24".into());
    }
    let j = u32::from_be_bytes(path[..4].try_into().unwrap());
    if (j as u64) >= (1u64 << h) {
        return Err("path index >= 2^h".into());
    }
    Ok((j, h))
}

/// W one-time key recovery from a 266-byte signature body; returns K.
pub fn w_recover(ps: &[u8], sig: &[u8], m: &[u8; 32]) -> Result<[u8; 32], String> {
    debug_assert_eq!(sig.len(), 266);
    let rho = &sig[0..8];
    let ctr = &sig[8..10];
    let d = qtag("digits", &[ps, rho, m, ctr]);
    let a: Vec<u8> = d[..16].to_vec();
    let sum: u32 = a.iter().map(|&x| x as u32).sum();
    if sum != 2040 {
        return Err("digit sum != 2040".into());
    }
    let mut tips = Vec::with_capacity(256);
    for i in 0..16usize {
        let mut t: [u8; 16] = sig[10 + 16 * i..26 + 16 * i].try_into().unwrap();
        for j in a[i] as u32..=254 {
            let h = sha256_parts(&[ps, &(i as u16).to_be_bytes(), &(j as u16).to_be_bytes(), &t]);
            t.copy_from_slice(&h[..16]);
        }
        tips.extend_from_slice(&t);
    }
    if qtag("salt", &[ps, &tips])[..8] != *rho {
        return Err("salt mismatch".into());
    }
    Ok(qtag("key", &[ps, &tips]))
}

/// Tree-form content: the 32-byte root-binding hash for key K at index j.
pub fn tree_content(pt: &[u8], j: u32, h: usize, path: &[u8], k: &[u8; 32]) -> [u8; 32] {
    let mut r: [u8; 16] = qtag("leaf", &[pt, &j.to_be_bytes(), k])[..16].try_into().unwrap();
    for l in 1..=h {
        let b = (j >> (l - 1)) & 1;
        let nl = &path[4 + 16 * (l - 1)..4 + 16 * l];
        let (left, right): (&[u8], &[u8]) = if b == 0 { (&r, nl) } else { (nl, &r) };
        let nr = qtag("node", &[pt, &[l as u8], &(j >> l).to_be_bytes(), left, right]);
        r.copy_from_slice(&nr[..16]);
    }
    qtag("tree", &[pt, &[h as u8], &r])
}
