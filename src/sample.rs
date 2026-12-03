//! Deterministic sampling from seeds.
//!
//! Anything a verifier has to re-derive (shadow permutations and randomness,
//! masks opened by seed, audited ballot randomness) comes from here, so the
//! mapping from seed to values is fixed by this file alone and does not
//! depend on the `rand` crate's distribution code.

use crate::hash::Hasher;
use num_bigint::{BigInt, BigUint};
use num_traits::One;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

pub type Seed = [u8; 32];

#[cfg(feature = "research-replay")]
thread_local! {
    static PUBLIC_FIXTURE_COUNTER: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Opt in to publicly reproducible coins on the isolated demo's single worker.
#[cfg(feature = "research-replay")]
pub fn enable_public_fixture() {
    assert!(rayon::current_thread_index().is_some());
    assert_eq!(rayon::current_num_threads(), 1);
    PUBLIC_FIXTURE_COUNTER.with(|counter| assert!(counter.replace(Some(0)).is_none()));
}

/// Draw from the OS unless this worker was explicitly put in public fixture mode.
pub fn fresh_seed() -> Seed {
    #[cfg(feature = "research-replay")]
    if let Some(seed) = PUBLIC_FIXTURE_COUNTER.with(|counter| {
        let index = counter.get()?;
        counter.set(Some(index.checked_add(1).expect("fixture seed counter")));
        Some(derive(&[0; 32], "research/public-replay/v1", index))
    }) {
        return seed;
    }
    let mut s = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut s);
    s
}

/// A sub-seed bound to a label and an index.
pub fn derive(seed: &Seed, label: &str, idx: u64) -> Seed {
    let mut h = Hasher::new("pqmix/derive");
    h.bytes(seed).bytes(label.as_bytes()).u64(idx);
    let d = h.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    out
}

/// ChaCha20 output stream with rejection samplers on top.
pub struct Prg {
    rng: ChaCha20Rng,
    buf: [u8; 4096],
    pos: usize,
}

impl Prg {
    pub fn new(seed: &Seed, stream: u64) -> Self {
        let mut rng = ChaCha20Rng::from_seed(*seed);
        rng.set_stream(stream);
        Prg { rng, buf: [0u8; 4096], pos: 4096 }
    }

    #[inline]
    fn byte(&mut self) -> u8 {
        if self.pos == self.buf.len() {
            self.rng.fill_bytes(&mut self.buf);
            self.pos = 0;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }

    pub fn u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        for x in b.iter_mut() {
            *x = self.byte();
        }
        u64::from_le_bytes(b)
    }

    pub fn seed(&mut self) -> Seed {
        let mut s = [0u8; 32];
        for x in s.iter_mut() {
            *x = self.byte();
        }
        s
    }

    /// Uniform in `[-b, b]` for `2b + 1 <= 256`, one byte per attempt.
    pub fn small(&mut self, b: i64, out: &mut [i64]) {
        let range = (2 * b + 1) as u16;
        assert!((1..=256).contains(&range));
        let limit = 256 - (256 % range);
        for x in out.iter_mut() {
            loop {
                let v = self.byte() as u16;
                if v < limit {
                    *x = (v % range) as i64 - b;
                    break;
                }
            }
        }
    }

    /// Uniform in `[0, m)`.
    pub fn below(&mut self, m: u64) -> u64 {
        assert!(m > 0);
        if m == 1 {
            return 0;
        }
        let mask = u64::MAX >> (m - 1).leading_zeros();
        loop {
            let x = self.u64() & mask;
            if x < m {
                return x;
            }
        }
    }

    /// Uniform in `[-b, b]` for `b < 2^62`.
    pub fn boxed(&mut self, b: i64, out: &mut [i64]) {
        assert!((0..(1i64 << 62)).contains(&b));
        let m = 2 * b as u64 + 1;
        for x in out.iter_mut() {
            *x = self.below(m) as i64 - b;
        }
    }

    /// Uniform in `[-b, b]` for `b < 2^126`.
    pub fn boxed_i128(&mut self, b: i128, out: &mut [i128]) {
        assert!((0..(1i128 << 126)).contains(&b));
        let m = 2 * b as u128 + 1;
        let mask = u128::MAX >> (m - 1).leading_zeros();
        for x in out.iter_mut() {
            *x = loop {
                let v = ((self.u64() as u128) | ((self.u64() as u128) << 64)) & mask;
                if v < m {
                    break v as i128 - b;
                }
            };
        }
    }

    /// Uniform in `[-b, b]` for an arbitrary bound.
    pub fn big_box(&mut self, b: &BigUint) -> BigInt {
        let m = b * 2u32 + BigUint::one();
        let bits = m.bits() as usize;
        let mut bytes = vec![0u8; bits.div_ceil(8)];
        loop {
            for x in bytes.iter_mut() {
                *x = self.byte();
            }
            if bits % 8 != 0 {
                let last = bytes.len() - 1;
                bytes[last] &= (1u8 << (bits % 8)) - 1;
            }
            let v = BigUint::from_bytes_le(&bytes);
            if v < m {
                return BigInt::from(v) - BigInt::from(b.clone());
            }
        }
    }

    /// A uniform permutation of `0..n` (Fisher-Yates).
    pub fn perm(&mut self, n: usize) -> Vec<u32> {
        let mut p: Vec<u32> = (0..n as u32).collect();
        for i in (1..n).rev() {
            let j = self.below(i as u64 + 1) as usize;
            p.swap(i, j);
        }
        p
    }
}

/// Inverse of a permutation.
pub fn invert(p: &[u32]) -> Vec<u32> {
    let mut inv = vec![0u32; p.len()];
    for (i, &x) in p.iter().enumerate() {
        inv[x as usize] = i as u32;
    }
    inv
}

/// True when `p` is a permutation of `0..p.len()`.
pub fn is_perm(p: &[u32]) -> bool {
    let mut seen = vec![false; p.len()];
    for &x in p {
        match seen.get_mut(x as usize) {
            Some(s) if !*s => *s = true,
            _ => return false,
        }
    }
    true
}
