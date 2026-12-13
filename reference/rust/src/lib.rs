//! Clean-room verifier for the QOP consensus rules (witness version 3).
//! std only: SHA-256, secp256k1, a small JSON reader and a tapscript subset.

pub mod json;
pub mod qop;
pub mod script;
pub mod ripemd160;
pub mod secp;
pub mod sha1;
pub mod sha256;
pub mod sighash;
pub mod tx;
pub mod u256;
pub mod verify;

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let b = s.as_bytes();
    let nib = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(format!("bad hex digit {}", c as char)),
        }
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    for i in (0..b.len()).step_by(2) {
        out.push(nib(b[i])? << 4 | nib(b[i + 1])?);
    }
    Ok(out)
}

pub fn hex_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}
