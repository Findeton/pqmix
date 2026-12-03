//! Arithmetic in R_q = Z_q[X]/(X^n + 1) with q = p_1 * ... * p_L (RNS form).
//!
//! Every prime satisfies p = 1 mod 2n, so each residue ring has a negacyclic
//! number-theoretic transform. Polynomials are stored as `L` rows of
//! residues. Whether a value is in coefficient or NTT form is a convention of
//! the caller and is stated on every field that holds one.

use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{One, ToPrimitive, Zero};

/// `a * b mod p` through a 128-bit product.
#[inline]
pub fn mulmod(a: u64, b: u64, p: u64) -> u64 {
    ((a as u128 * b as u128) % (p as u128)) as u64
}

/// `b^e mod p`.
pub fn powmod(mut b: u64, mut e: u64, p: u64) -> u64 {
    let mut r = 1u64;
    b %= p;
    while e > 0 {
        if e & 1 == 1 {
            r = mulmod(r, b, p);
        }
        b = mulmod(b, b, p);
        e >>= 1;
    }
    r
}

/// Deterministic Miller-Rabin, exact for all 64-bit inputs.
pub fn is_prime(n: u64) -> bool {
    const BASES: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    if n < 2 {
        return false;
    }
    for &q in &BASES {
        if n % q == 0 {
            return n == q;
        }
    }
    let (mut d, mut s) = (n - 1, 0u32);
    while d % 2 == 0 {
        d /= 2;
        s += 1;
    }
    'witness: for &a in &BASES {
        let mut x = powmod(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        for _ in 0..s - 1 {
            x = mulmod(x, x, n);
            if x == n - 1 {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

/// Shoup companion of a fixed multiplicand `w < p`.
#[inline]
fn shoup(w: u64, p: u64) -> u64 {
    (((w as u128) << 64) / (p as u128)) as u64
}

/// `x * w mod p` for a fixed `w` with companion `ws`; needs `p < 2^63`.
#[inline]
fn mul_shoup(x: u64, w: u64, ws: u64, p: u64) -> u64 {
    let q = ((x as u128 * ws as u128) >> 64) as u64;
    let r = w.wrapping_mul(x).wrapping_sub(q.wrapping_mul(p));
    if r >= p {
        r - p
    } else {
        r
    }
}

/// One RNS prime with its transform tables.
#[derive(Clone, Debug)]
pub struct Modulus {
    pub p: u64,
    n: usize,
    psi: Vec<u64>,
    psi_s: Vec<u64>,
    ipsi: Vec<u64>,
    ipsi_s: Vec<u64>,
    ninv: u64,
    ninv_s: u64,
}

impl Modulus {
    pub fn new(p: u64, n: usize) -> Self {
        assert!(n.is_power_of_two() && n >= 2);
        assert!(p < (1u64 << 62) && (p - 1) % (2 * n as u64) == 0 && is_prime(p));
        // A primitive 2n-th root of unity: x^n = -1.
        let mut psi = 0;
        for g in 2..p {
            let x = powmod(g, (p - 1) / (2 * n as u64), p);
            if powmod(x, n as u64, p) == p - 1 {
                psi = x;
                break;
            }
        }
        let ipsi_root = powmod(psi, p - 2, p);
        let logn = n.trailing_zeros();
        let mut t = Modulus {
            p,
            n,
            psi: vec![0; n],
            psi_s: vec![0; n],
            ipsi: vec![0; n],
            ipsi_s: vec![0; n],
            ninv: powmod(n as u64, p - 2, p),
            ninv_s: 0,
        };
        t.ninv_s = shoup(t.ninv, p);
        for i in 0..n {
            let br = ((i as u32).reverse_bits() >> (32 - logn)) as u64;
            t.psi[i] = powmod(psi, br, p);
            t.psi_s[i] = shoup(t.psi[i], p);
            t.ipsi[i] = powmod(ipsi_root, br, p);
            t.ipsi_s[i] = shoup(t.ipsi[i], p);
        }
        t
    }

    /// In-place forward negacyclic transform (coefficients to evaluations).
    pub fn ntt(&self, a: &mut [u64]) {
        let (p, n) = (self.p, self.n);
        debug_assert_eq!(a.len(), n);
        let (mut t, mut m) = (n, 1);
        while m < n {
            t >>= 1;
            for i in 0..m {
                let j1 = 2 * i * t;
                let (s, ss) = (self.psi[m + i], self.psi_s[m + i]);
                let (lo, hi) = a[j1..j1 + 2 * t].split_at_mut(t);
                for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                    let u = *x;
                    let v = mul_shoup(*y, s, ss, p);
                    let mut sum = u + v;
                    if sum >= p {
                        sum -= p;
                    }
                    *x = sum;
                    *y = if u >= v { u - v } else { u + p - v };
                }
            }
            m <<= 1;
        }
    }

    /// In-place inverse transform.
    pub fn intt(&self, a: &mut [u64]) {
        let (p, n) = (self.p, self.n);
        debug_assert_eq!(a.len(), n);
        let (mut t, mut m) = (1, n);
        while m > 1 {
            let h = m >> 1;
            let mut j1 = 0;
            for i in 0..h {
                let (s, ss) = (self.ipsi[h + i], self.ipsi_s[h + i]);
                let (lo, hi) = a[j1..j1 + 2 * t].split_at_mut(t);
                for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                    let (u, v) = (*x, *y);
                    let mut sum = u + v;
                    if sum >= p {
                        sum -= p;
                    }
                    let d = if u >= v { u - v } else { u + p - v };
                    *x = sum;
                    *y = mul_shoup(d, s, ss, p);
                }
                j1 += 2 * t;
            }
            t <<= 1;
            m = h;
        }
        for x in a.iter_mut() {
            *x = mul_shoup(*x, self.ninv, self.ninv_s, p);
        }
    }
}

/// A vector of residue rows: `L` rows, one per prime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RPoly(pub Vec<Vec<u64>>);

impl RPoly {
    pub fn len(&self) -> usize {
        self.0.first().map_or(0, Vec::len)
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A fixed multiplicand in NTT form with its Shoup companions.
#[derive(Clone, Debug)]
pub struct Fixed {
    pub v: RPoly,
    s: RPoly,
}

/// The ring context.
#[derive(Clone, Debug)]
pub struct Ring {
    pub n: usize,
    pub ms: Vec<Modulus>,
    pub q: BigUint,
    crt: Vec<BigUint>,
}

impl Ring {
    /// Builds a ring with `count` distinct primes just below `2^bits`.
    pub fn new(n: usize, bits: u32, count: usize) -> Self {
        assert!((20..=61).contains(&bits));
        let step = 2 * n as u64;
        let mut cand = ((1u64 << bits) - 1) / step * step + 1;
        let mut primes = Vec::new();
        while primes.len() < count {
            if cand < (1u64 << bits) && is_prime(cand) {
                primes.push(cand);
            }
            cand -= step;
        }
        Self::from_primes(n, &primes)
    }

    pub fn from_primes(n: usize, primes: &[u64]) -> Self {
        let ms: Vec<Modulus> = primes.iter().map(|&p| Modulus::new(p, n)).collect();
        let q: BigUint = primes.iter().map(|&p| BigUint::from(p)).product();
        let crt = primes
            .iter()
            .map(|&p| {
                let rest = &q / p;
                let r = (&rest % p).to_u64().expect("residue fits");
                (&rest * powmod(r, p - 2, p)) % &q
            })
            .collect();
        Ring { n, ms, q, crt }
    }

    pub fn levels(&self) -> usize {
        self.ms.len()
    }

    pub fn zero(&self, len: usize) -> RPoly {
        RPoly(vec![vec![0; len]; self.ms.len()])
    }

    /// Reduces small signed integers into every residue ring.
    pub fn from_i64(&self, v: &[i64]) -> RPoly {
        RPoly(
            self.ms
                .iter()
                .map(|m| v.iter().map(|&x| x.rem_euclid(m.p as i64) as u64).collect())
                .collect(),
        )
    }

    pub fn from_i128(&self, v: &[i128]) -> RPoly {
        RPoly(
            self.ms
                .iter()
                .map(|m| v.iter().map(|&x| x.rem_euclid(m.p as i128) as u64).collect())
                .collect(),
        )
    }

    pub fn from_big(&self, v: &[BigInt]) -> RPoly {
        RPoly(
            self.ms
                .iter()
                .map(|m| {
                    let p = BigInt::from(m.p);
                    v.iter()
                        .map(|x| (((x % &p) + &p) % &p).to_u64().expect("residue fits"))
                        .collect()
                })
                .collect(),
        )
    }

    pub fn ntt(&self, a: &mut RPoly) {
        for (m, row) in self.ms.iter().zip(a.0.iter_mut()) {
            m.ntt(row);
        }
    }

    pub fn intt(&self, a: &mut RPoly) {
        for (m, row) in self.ms.iter().zip(a.0.iter_mut()) {
            m.intt(row);
        }
    }

    pub fn add_assign(&self, a: &mut RPoly, b: &RPoly) {
        for ((m, x), y) in self.ms.iter().zip(a.0.iter_mut()).zip(b.0.iter()) {
            debug_assert_eq!(x.len(), y.len());
            for (s, t) in x.iter_mut().zip(y.iter()) {
                let mut r = *s + *t;
                if r >= m.p {
                    r -= m.p;
                }
                *s = r;
            }
        }
    }

    pub fn sub_assign(&self, a: &mut RPoly, b: &RPoly) {
        for ((m, x), y) in self.ms.iter().zip(a.0.iter_mut()).zip(b.0.iter()) {
            debug_assert_eq!(x.len(), y.len());
            for (s, t) in x.iter_mut().zip(y.iter()) {
                *s = if *s >= *t { *s - *t } else { *s + m.p - *t };
            }
        }
    }

    /// Doubles every residue.
    pub fn double(&self, a: &mut RPoly) {
        for (m, x) in self.ms.iter().zip(a.0.iter_mut()) {
            for s in x.iter_mut() {
                let mut r = *s * 2;
                if r >= m.p {
                    r -= m.p;
                }
                *s = r;
            }
        }
    }

    /// Pointwise product of two NTT-form values.
    pub fn mul(&self, a: &RPoly, b: &RPoly) -> RPoly {
        RPoly(
            self.ms
                .iter()
                .zip(a.0.iter().zip(b.0.iter()))
                .map(|(m, (x, y))| x.iter().zip(y).map(|(&s, &t)| mulmod(s, t, m.p)).collect())
                .collect(),
        )
    }

    /// Multiplies every residue row by a per-prime constant.
    pub fn scale(&self, a: &mut RPoly, c: &[u64]) {
        for ((m, x), &k) in self.ms.iter().zip(a.0.iter_mut()).zip(c) {
            let ks = shoup(k, m.p);
            for s in x.iter_mut() {
                *s = mul_shoup(*s, k, ks, m.p);
            }
        }
    }

    pub fn fix(&self, v: RPoly) -> Fixed {
        let s = RPoly(
            self.ms
                .iter()
                .zip(v.0.iter())
                .map(|(m, row)| row.iter().map(|&w| shoup(w, m.p)).collect())
                .collect(),
        );
        Fixed { v, s }
    }

    /// Pointwise product with a fixed NTT-form multiplicand.
    pub fn mul_fixed(&self, f: &Fixed, x: &RPoly) -> RPoly {
        RPoly(
            self.ms
                .iter()
                .zip(f.v.0.iter().zip(f.s.0.iter()))
                .zip(x.0.iter())
                .map(|((m, (w, ws)), row)| {
                    row.iter()
                        .zip(w.iter().zip(ws))
                        .map(|(&a, (&b, &bs))| mul_shoup(a, b, bs, m.p))
                        .collect()
                })
                .collect(),
        )
    }

    /// First `len` coefficients of a coefficient-form value.
    pub fn truncate(&self, a: &RPoly, len: usize) -> RPoly {
        RPoly(a.0.iter().map(|row| row[..len].to_vec()).collect())
    }

    /// The integer in `[0, q)` with the given residues at position `idx`.
    pub fn lift(&self, a: &RPoly, idx: usize) -> BigUint {
        let mut acc = BigUint::zero();
        for (row, c) in a.0.iter().zip(&self.crt) {
            acc += c * row[idx];
        }
        acc % &self.q
    }

    /// Centered representative in `(-q/2, q/2]`.
    pub fn lift_centered(&self, a: &RPoly, idx: usize) -> BigInt {
        let x = self.lift(a, idx);
        if &x * 2u32 > self.q {
            BigInt::from_biguint(Sign::Minus, &self.q - x)
        } else {
            BigInt::from_biguint(Sign::Plus, x)
        }
    }

    /// Residues of a non-negative integer.
    pub fn residues(&self, x: &BigUint) -> Vec<u64> {
        self.ms.iter().map(|m| (x % m.p).to_u64().expect("residue fits")).collect()
    }

    /// Bytes needed to store one residue of the largest prime.
    pub fn residue_bytes(&self) -> usize {
        self.ms.iter().map(|m| (64 - m.p.leading_zeros() as usize).div_ceil(8)).max().unwrap_or(0)
    }

    pub fn q_bits(&self) -> u64 {
        self.q.bits()
    }
}

/// `2^k` as a big integer.
pub fn pow2(k: u32) -> BigUint {
    BigUint::one() << k
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schoolbook(a: &[u64], b: &[u64], p: u64) -> Vec<u64> {
        let n = a.len();
        let mut c = vec![0u64; n];
        for i in 0..n {
            for j in 0..n {
                let prod = mulmod(a[i], b[j], p);
                let k = (i + j) % n;
                if i + j < n {
                    c[k] = (c[k] + prod) % p;
                } else {
                    c[k] = (c[k] + p - prod) % p;
                }
            }
        }
        c
    }

    #[test]
    fn ntt_matches_schoolbook() {
        let ring = Ring::new(64, 45, 2);
        for m in &ring.ms {
            let a: Vec<u64> = (0..64u64).map(|i| (i * 7919 + 13) % m.p).collect();
            let b: Vec<u64> = (0..64u64).map(|i| (i * i * 104729 + 5) % m.p).collect();
            let want = schoolbook(&a, &b, m.p);
            let (mut fa, mut fb) = (a.clone(), b.clone());
            m.ntt(&mut fa);
            m.ntt(&mut fb);
            let mut fc: Vec<u64> = fa.iter().zip(&fb).map(|(&x, &y)| mulmod(x, y, m.p)).collect();
            m.intt(&mut fc);
            assert_eq!(fc, want);
            let mut back = a.clone();
            m.ntt(&mut back);
            m.intt(&mut back);
            assert_eq!(back, a);
        }
    }

    #[test]
    fn crt_round_trip() {
        let ring = Ring::new(16, 40, 3);
        let x = BigInt::from(-123456789012345678i64) * BigInt::from(1u64 << 40);
        let r = ring.from_big(&[x.clone()]);
        assert_eq!(ring.lift_centered(&r, 0), x);
    }
}
