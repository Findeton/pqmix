//! The encryption scheme.
//!
//! Public key `(a, b)` with `b = a*s + e`. A mix-stage ciphertext is
//! `(u, v)` with `u = a*r + e1` in R_q and `v = trunc(b*r) + e2 + delta*m`,
//! where `trunc` keeps the first `ell` coefficients. The phase is
//! `v - trunc(s*u) = delta*m + trunc(e*r - s*e1) + e2`.
//!
//! Adding an encryption of zero re-randomizes a ciphertext, and encryptions
//! of zero are linear in their randomness `(r, e1, e2)` over the integers.
//! The shuffle proof uses nothing but that linearity.

use crate::hash::{Digest, Hasher};
use crate::params::Params;
use crate::ring::{Fixed, RPoly};
use crate::sample::Prg;

/// Encryption key in NTT form.
#[derive(Clone, Debug)]
pub struct PublicKey {
    pub a: Fixed,
    pub b: Fixed,
    pub digest: Digest,
}

impl PublicKey {
    pub fn new(p: &Params, a: RPoly, b: RPoly) -> Self {
        let mut h = Hasher::new("pqmix/pk");
        h.poly(&a).poly(&b);
        PublicKey { a: p.ring.fix(a), b: p.ring.fix(b), digest: h.finish() }
    }
}

/// Encryption randomness: `r` and `e1` have `n` entries, `e2` has `ell`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rand {
    pub r: Vec<i64>,
    pub e1: Vec<i64>,
    pub e2: Vec<i64>,
}

impl Rand {
    pub fn zero(p: &Params) -> Self {
        Rand { r: vec![0; p.cfg.n], e1: vec![0; p.cfg.n], e2: vec![0; p.cfg.ell] }
    }

    /// Honest re-encryption randomness: ternary `r`, errors in `[-be, be]`.
    pub fn sample(p: &Params, prg: &mut Prg) -> Self {
        let mut x = Rand::zero(p);
        prg.small(1, &mut x.r);
        prg.small(p.cfg.be, &mut x.e1);
        prg.small(p.cfg.be, &mut x.e2);
        x
    }

    /// Uniform in the given boxes for the `r` part and the error parts.
    pub fn sample_box(p: &Params, prg: &mut Prg, br: i64, be: i64) -> Self {
        let mut x = Rand::zero(p);
        prg.boxed(br, &mut x.r);
        prg.boxed(be, &mut x.e1);
        prg.boxed(be, &mut x.e2);
        x
    }

    pub fn add_assign(&mut self, o: &Rand) {
        for (a, b) in self.r.iter_mut().zip(&o.r) {
            *a += b;
        }
        for (a, b) in self.e1.iter_mut().zip(&o.e1) {
            *a += b;
        }
        for (a, b) in self.e2.iter_mut().zip(&o.e2) {
            *a += b;
        }
    }

    pub fn sub_assign(&mut self, o: &Rand) {
        for (a, b) in self.r.iter_mut().zip(&o.r) {
            *a -= b;
        }
        for (a, b) in self.e1.iter_mut().zip(&o.e1) {
            *a -= b;
        }
        for (a, b) in self.e2.iter_mut().zip(&o.e2) {
            *a -= b;
        }
    }

    /// True when the `r` part is within `br` and the error parts within `be`.
    pub fn within(&self, br: i64, be: i64) -> bool {
        self.r.iter().all(|x| (-br..=br).contains(x))
            && self.e1.iter().all(|x| (-be..=be).contains(x))
            && self.e2.iter().all(|x| (-be..=be).contains(x))
    }

    pub fn shape_ok(&self, p: &Params) -> bool {
        self.r.len() == p.cfg.n && self.e1.len() == p.cfg.n && self.e2.len() == p.cfg.ell
    }
}

/// Mix-stage ciphertext. `u` is in NTT form (`n` entries per prime); `v` is
/// in coefficient form (`ell` entries per prime).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ct {
    pub u: RPoly,
    pub v: RPoly,
}

impl Ct {
    pub fn zero(p: &Params) -> Self {
        Ct { u: p.ring.zero(p.cfg.n), v: p.ring.zero(p.cfg.ell) }
    }

    pub fn add_assign(&mut self, p: &Params, o: &Ct) {
        p.ring.add_assign(&mut self.u, &o.u);
        p.ring.add_assign(&mut self.v, &o.v);
    }

    pub fn sub_assign(&mut self, p: &Params, o: &Ct) {
        p.ring.sub_assign(&mut self.u, &o.u);
        p.ring.sub_assign(&mut self.v, &o.v);
    }

    pub fn absorb(&self, h: &mut Hasher) {
        h.poly(&self.u).poly(&self.v);
    }

    pub fn shape_ok(&self, p: &Params) -> bool {
        let l = p.levels();
        self.u.0.len() == l
            && self.v.0.len() == l
            && self.u.0.iter().zip(&p.ring.ms).all(|(row, m)| row.len() == p.cfg.n && row.iter().all(|&x| x < m.p))
            && self.v.0.iter().zip(&p.ring.ms).all(|(row, m)| row.len() == p.cfg.ell && row.iter().all(|&x| x < m.p))
    }
}

/// Encryption of zero with the given randomness.
pub fn enc0(p: &Params, pk: &PublicKey, rho: &Rand) -> Ct {
    let rg = &p.ring;
    let mut rh = rg.from_i64(&rho.r);
    rg.ntt(&mut rh);
    let mut u = rg.mul_fixed(&pk.a, &rh);
    let mut e1 = rg.from_i64(&rho.e1);
    rg.ntt(&mut e1);
    rg.add_assign(&mut u, &e1);
    let mut br = rg.mul_fixed(&pk.b, &rh);
    rg.intt(&mut br);
    let mut v = rg.truncate(&br, p.cfg.ell);
    rg.add_assign(&mut v, &rg.from_i64(&rho.e2));
    Ct { u, v }
}

/// Digest of a ciphertext list.
pub fn list_digest(cts: &[Ct]) -> Digest {
    let mut h = Hasher::new("pqmix/ct-list");
    h.u64(cts.len() as u64);
    for c in cts {
        c.absorb(&mut h);
    }
    h.finish()
}

/// Packs payload bytes into plaintext coefficients, one byte each.
pub fn encode(p: &Params, payload: &[u8]) -> Vec<u64> {
    assert!(p.cfg.t > 255 && payload.len() <= p.cfg.ell);
    let mut m = vec![0u64; p.cfg.ell];
    for (x, &b) in m.iter_mut().zip(payload) {
        *x = b as u64;
    }
    m
}

/// Inverse of [`encode`]; `None` if a coefficient is not a byte.
pub fn decode(m: &[u64]) -> Option<Vec<u8>> {
    m.iter().map(|&x| u8::try_from(x).ok()).collect()
}
