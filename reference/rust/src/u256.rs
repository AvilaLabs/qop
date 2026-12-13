//! 256-bit unsigned integers (little-endian limbs) and modular arithmetic for
//! moduli of the form 2^256 - c with c small (the secp256k1 p and n).

use std::cmp::Ordering;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);

    pub fn from_u64(v: u64) -> U256 {
        U256([v, 0, 0, 0])
    }

    pub fn from_be_bytes(b: &[u8]) -> U256 {
        assert_eq!(b.len(), 32);
        let mut l = [0u64; 4];
        for i in 0..4 {
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[32 - 8 * (i + 1)..32 - 8 * i]);
            l[i] = u64::from_be_bytes(w);
        }
        U256(l)
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[32 - 8 * (i + 1)..32 - 8 * i].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    pub fn from_hex(s: &str) -> U256 {
        let v = crate::hex_decode(s).expect("hex");
        let mut b = [0u8; 32];
        b[32 - v.len()..].copy_from_slice(&v);
        U256::from_be_bytes(&b)
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }

    pub fn is_odd(&self) -> bool {
        self.0[0] & 1 == 1
    }

    pub fn bit(&self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }

    pub fn add(&self, o: &U256) -> (U256, bool) {
        let mut r = [0u64; 4];
        let mut c = 0u128;
        for i in 0..4 {
            let t = self.0[i] as u128 + o.0[i] as u128 + c;
            r[i] = t as u64;
            c = t >> 64;
        }
        (U256(r), c != 0)
    }

    pub fn sub(&self, o: &U256) -> (U256, bool) {
        let mut r = [0u64; 4];
        let mut br = 0i128;
        for i in 0..4 {
            let t = self.0[i] as i128 - o.0[i] as i128 - br;
            if t < 0 {
                r[i] = (t + (1i128 << 64)) as u64;
                br = 1;
            } else {
                r[i] = t as u64;
                br = 0;
            }
        }
        (U256(r), br != 0)
    }

    pub fn shr(&self, n: usize) -> U256 {
        let mut r = *self;
        for _ in 0..n {
            for i in 0..4 {
                r.0[i] >>= 1;
                if i < 3 {
                    r.0[i] |= r.0[i + 1] << 63;
                }
            }
        }
        r
    }

    pub fn mul_wide(&self, o: &U256) -> [u64; 8] {
        let mut r = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let t = self.0[i] as u128 * o.0[j] as u128 + r[i + j] as u128 + carry;
                r[i + j] = t as u64;
                carry = t >> 64;
            }
            r[i + 4] = carry as u64;
        }
        r
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, o: &U256) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for U256 {
    fn cmp(&self, o: &U256) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&o.0[i]) {
                Ordering::Equal => {}
                x => return x,
            }
        }
        Ordering::Equal
    }
}

/// Arithmetic modulo m, where m = 2^256 - c and c < 2^130.
#[derive(Clone, Copy)]
pub struct Modulus {
    pub m: U256,
    c: U256,
}

impl Modulus {
    pub fn new(m: U256) -> Modulus {
        let c = U256::ZERO.sub(&m).0;
        Modulus { m, c }
    }

    pub fn reduce_wide(&self, mut w: [u64; 8]) -> U256 {
        loop {
            let hi = U256([w[4], w[5], w[6], w[7]]);
            let lo = U256([w[0], w[1], w[2], w[3]]);
            if hi.is_zero() {
                let mut r = lo;
                while r >= self.m {
                    r = r.sub(&self.m).0;
                }
                return r;
            }
            let prod = hi.mul_wide(&self.c);
            let mut carry = 0u128;
            let mut nw = [0u64; 8];
            for i in 0..8 {
                let l = if i < 4 { lo.0[i] } else { 0 };
                let t = prod[i] as u128 + l as u128 + carry;
                nw[i] = t as u64;
                carry = t >> 64;
            }
            w = nw;
        }
    }

    /// Reduce an arbitrary 256-bit value.
    pub fn reduce(&self, a: &U256) -> U256 {
        let mut r = *a;
        while r >= self.m {
            r = r.sub(&self.m).0;
        }
        r
    }

    pub fn add(&self, a: &U256, b: &U256) -> U256 {
        let (s, c) = a.add(b);
        if c || s >= self.m {
            s.sub(&self.m).0
        } else {
            s
        }
    }

    pub fn sub(&self, a: &U256, b: &U256) -> U256 {
        let (d, br) = a.sub(b);
        if br {
            d.add(&self.m).0
        } else {
            d
        }
    }

    pub fn neg(&self, a: &U256) -> U256 {
        if a.is_zero() {
            *a
        } else {
            self.m.sub(a).0
        }
    }

    pub fn mul(&self, a: &U256, b: &U256) -> U256 {
        self.reduce_wide(a.mul_wide(b))
    }

    pub fn pow(&self, a: &U256, e: &U256) -> U256 {
        let mut r = U256::ONE;
        for i in (0..256).rev() {
            r = self.mul(&r, &r);
            if e.bit(i) {
                r = self.mul(&r, a);
            }
        }
        r
    }

    /// Inverse via Fermat (m prime); inv(0) = 0.
    pub fn inv(&self, a: &U256) -> U256 {
        let e = self.m.sub(&U256::from_u64(2)).0;
        self.pow(a, &e)
    }
}
