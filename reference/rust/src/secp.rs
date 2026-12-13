//! secp256k1 field/scalar arithmetic, affine group law, BIP 340 verification.

use crate::sha256::tagged_hash;
use crate::u256::{Modulus, U256};

pub fn fp() -> Modulus {
    Modulus::new(U256::from_hex(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F",
    ))
}
pub fn fn_() -> Modulus {
    Modulus::new(U256::from_hex(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
    ))
}
pub fn order() -> U256 {
    fn_().m
}

/// Affine point; None is the point at infinity.
pub type Point = Option<(U256, U256)>;

pub fn generator() -> Point {
    Some((
        U256::from_hex("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
        U256::from_hex("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"),
    ))
}

pub fn point_neg(p: &Point) -> Point {
    p.map(|(x, y)| (x, fp().neg(&y)))
}

pub fn point_add(a: &Point, b: &Point) -> Point {
    let f = fp();
    match (a, b) {
        (None, _) => *b,
        (_, None) => *a,
        (Some((x1, y1)), Some((x2, y2))) => {
            let lam = if x1 == x2 {
                if y1 != y2 || y1.is_zero() {
                    return None;
                }
                let x2s = f.mul(x1, x1);
                let num = f.add(&f.add(&x2s, &x2s), &x2s);
                let den = f.add(y1, y1);
                f.mul(&num, &f.inv(&den))
            } else {
                f.mul(&f.sub(y2, y1), &f.inv(&f.sub(x2, x1)))
            };
            let x3 = f.sub(&f.sub(&f.mul(&lam, &lam), x1), x2);
            let y3 = f.sub(&f.mul(&lam, &f.sub(x1, &x3)), y1);
            Some((x3, y3))
        }
    }
}

pub fn point_mul(k: &U256, p: &Point) -> Point {
    let mut r: Point = None;
    for i in (0..256).rev() {
        r = point_add(&r, &r);
        if k.bit(i) {
            r = point_add(&r, p);
        }
    }
    r
}

/// Lift an x coordinate to the point with even y (BIP 340 lift_x).
pub fn lift_x(x: &U256) -> Option<(U256, U256)> {
    let f = fp();
    if *x >= f.m {
        return None;
    }
    let x3 = f.mul(&f.mul(x, x), x);
    let y2 = f.add(&x3, &U256::from_u64(7));
    let e = f.m.add(&U256::ONE).0.shr(2);
    let y = f.pow(&y2, &e);
    if f.mul(&y, &y) != y2 {
        return None;
    }
    let y = if y.is_odd() { f.neg(&y) } else { y };
    Some((*x, y))
}

/// 33-byte compressed encoding of a finite point.
pub fn compress(p: &(U256, U256)) -> [u8; 33] {
    let mut o = [0u8; 33];
    o[0] = if p.1.is_odd() { 3 } else { 2 };
    o[1..].copy_from_slice(&p.0.to_be_bytes());
    o
}

/// BIP 340 verification. `pk` is the 32-byte x-only key.
pub fn schnorr_verify(msg: &[u8], pk: &[u8; 32], sig: &[u8; 64]) -> bool {
    let n = fn_();
    let p = match lift_x(&U256::from_be_bytes(pk)) {
        Some(p) => p,
        None => return false,
    };
    let r = U256::from_be_bytes(&sig[..32]);
    let s = U256::from_be_bytes(&sig[32..]);
    if r >= fp().m || s >= n.m {
        return false;
    }
    let e = n.reduce(&U256::from_be_bytes(&tagged_hash(
        "BIP0340/challenge",
        &[&sig[..32], pk, msg],
    )));
    let sg = point_mul(&s, &generator());
    let ep = point_mul(&n.neg(&e), &Some(p));
    match point_add(&sg, &ep) {
        None => false,
        Some((x, y)) => !y.is_odd() && x == r,
    }
}

#[cfg(test)]
pub fn schnorr_sign(sk: &[u8; 32], msg: &[u8], aux: &[u8; 32]) -> [u8; 64] {
    let n = fn_();
    let d0 = U256::from_be_bytes(sk);
    let pt = point_mul(&d0, &generator()).unwrap();
    let d = if pt.1.is_odd() { n.neg(&d0) } else { d0 };
    let px = pt.0.to_be_bytes();
    let t = {
        let h = tagged_hash("BIP0340/aux", &[aux]);
        let dd = d.to_be_bytes();
        let mut x = [0u8; 32];
        for i in 0..32 {
            x[i] = dd[i] ^ h[i];
        }
        x
    };
    let k0 = n.reduce(&U256::from_be_bytes(&tagged_hash("BIP0340/nonce", &[&t, &px, msg])));
    let rp = point_mul(&k0, &generator()).unwrap();
    let k = if rp.1.is_odd() { n.neg(&k0) } else { k0 };
    let rx = rp.0.to_be_bytes();
    let e = n.reduce(&U256::from_be_bytes(&tagged_hash("BIP0340/challenge", &[&rx, &px, msg])));
    let s = n.add(&k, &n.mul(&e, &d));
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&rx);
    sig[32..].copy_from_slice(&s.to_be_bytes());
    sig
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex_decode, hex_encode};

    fn h32(s: &str) -> [u8; 32] {
        hex_decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn g_multiples() {
        let g = generator();
        let two = point_mul(&U256::from_u64(2), &g).unwrap();
        assert_eq!(
            hex_encode(&two.0.to_be_bytes()),
            "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        );
        assert_eq!(
            hex_encode(&two.1.to_be_bytes()),
            "1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a"
        );
        let three = point_mul(&U256::from_u64(3), &g).unwrap();
        assert_eq!(
            hex_encode(&three.0.to_be_bytes()),
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
        );
        assert_eq!(point_add(&g, &point_neg(&g)), None);
        // (n-1)G = -G, nG = infinity
        let n1 = order().sub(&U256::ONE).0;
        assert_eq!(point_mul(&n1, &g), point_neg(&g));
        assert_eq!(point_mul(&order(), &g), None);
        // 2G via add == 2G via mul
        assert_eq!(point_add(&g, &g), Some(two));
    }

    #[test]
    fn modular() {
        let f = fp();
        let a = U256::from_hex("123456789abcdef0fedcba98765432100123456789abcdef0fedcba987654321");
        assert_eq!(f.mul(&a, &f.inv(&a)), U256::ONE);
        let n = fn_();
        assert_eq!(n.mul(&a, &n.inv(&a)), U256::ONE);
        assert_eq!(f.add(&f.neg(&a), &a), U256::ZERO);
        // lift_x of G.x gives G (G.y is even? G.y ends in ...b8, even)
        let (x, y) = lift_x(&generator().unwrap().0).unwrap();
        assert_eq!((x, y), generator().unwrap());
        assert!(lift_x(&U256::from_hex("0000000000000000000000000000000000000000000000000000000000000005")).is_none());
    }

    fn check(pk: &str, msg: &str, sig: &str, ok: bool) {
        let m = hex_decode(msg).unwrap();
        let s: [u8; 64] = hex_decode(sig).unwrap().try_into().unwrap();
        assert_eq!(schnorr_verify(&m, &h32(pk), &s), ok, "pk {pk}");
    }

    #[test]
    fn bip340_vectors_0_to_3() {
        check(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
            true,
        );
        check(
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
            true,
        );
        // Vector 2's published signature is not reproduced here from memory;
        // its key/message/aux are checked by sign-and-verify in the next test.
        check(
            "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3",
            true,
        );
    }

    #[test]
    fn sign_reproduces_vectors_and_roundtrips() {
        // vector 0: sk = 3, aux = 0, msg = 0
        let mut sk = [0u8; 32];
        sk[31] = 3;
        let sig = schnorr_sign(&sk, &[0u8; 32], &[0u8; 32]);
        assert_eq!(
            hex_encode(&sig).to_uppercase(),
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"
        );
        // vector 2 inputs: sign then verify against the published pubkey
        let sk2 = h32("C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9");
        let aux2 = h32("C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906");
        let msg2 = h32("7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C");
        let pk2 = h32("DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8");
        let sig2 = schnorr_sign(&sk2, &msg2, &aux2);
        assert!(schnorr_verify(&msg2, &pk2, &sig2));
        let mut bad = sig2;
        bad[40] ^= 1;
        assert!(!schnorr_verify(&msg2, &pk2, &bad));
        // vector 3 inputs
        let sk3 = h32("0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710");
        let sig3 = schnorr_sign(&sk3, &[0xff; 32], &[0xff; 32]);
        assert_eq!(
            hex_encode(&sig3).to_uppercase(),
            "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3"
        );
    }
}
