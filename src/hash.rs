//! SHAKE256 transcripts. Every component is length-prefixed, and every
//! transcript starts with a domain label, so two different structures never
//! hash the same byte string.

use crate::ring::RPoly;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

/// Digest length in bytes (384 bits).
pub const DIGEST_LEN: usize = 48;
pub type Digest = [u8; DIGEST_LEN];

pub struct Hasher(Shake256);

impl Hasher {
    pub fn new(domain: &str) -> Self {
        let mut h = Hasher(Shake256::default());
        h.bytes(domain.as_bytes());
        h
    }

    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0.update(&(b.len() as u64).to_le_bytes());
        self.0.update(b);
        self
    }

    pub fn u64(&mut self, x: u64) -> &mut Self {
        self.0.update(&x.to_le_bytes());
        self
    }

    pub fn u64s(&mut self, v: &[u64]) -> &mut Self {
        self.0.update(&(v.len() as u64).to_le_bytes());
        let mut buf = [0u8; 4096];
        for chunk in v.chunks(512) {
            for (i, x) in chunk.iter().enumerate() {
                buf[8 * i..8 * i + 8].copy_from_slice(&x.to_le_bytes());
            }
            self.0.update(&buf[..8 * chunk.len()]);
        }
        self
    }

    pub fn i64s(&mut self, v: &[i64]) -> &mut Self {
        self.0.update(&(v.len() as u64).to_le_bytes());
        let mut buf = [0u8; 4096];
        for chunk in v.chunks(512) {
            for (i, x) in chunk.iter().enumerate() {
                buf[8 * i..8 * i + 8].copy_from_slice(&x.to_le_bytes());
            }
            self.0.update(&buf[..8 * chunk.len()]);
        }
        self
    }

    pub fn u32s(&mut self, v: &[u32]) -> &mut Self {
        self.0.update(&(v.len() as u64).to_le_bytes());
        for x in v {
            self.0.update(&x.to_le_bytes());
        }
        self
    }

    pub fn poly(&mut self, p: &RPoly) -> &mut Self {
        self.u64(p.0.len() as u64);
        for row in &p.0 {
            self.u64s(row);
        }
        self
    }

    pub fn finish(self) -> Digest {
        let mut out = [0u8; DIGEST_LEN];
        self.0.finalize_xof().read(&mut out);
        out
    }

    /// Finalizes into an output stream of arbitrary length.
    pub fn stream(self) -> Stream {
        Stream(Box::new(self.0.finalize_xof()))
    }
}

/// Challenge stream derived from a transcript.
pub struct Stream(Box<dyn XofReader>);

impl Stream {
    pub fn fill(&mut self, out: &mut [u8]) {
        self.0.read(out);
    }

    pub fn u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.read(&mut b);
        u64::from_le_bytes(b)
    }

    /// `count` challenge bits packed into 64-bit words; unused high bits are zero.
    pub fn bits(&mut self, count: usize) -> Vec<u64> {
        let mut words: Vec<u64> = (0..count.div_ceil(64)).map(|_| self.u64()).collect();
        let rem = count % 64;
        if rem != 0 {
            if let Some(last) = words.last_mut() {
                *last &= (1u64 << rem) - 1;
            }
        }
        words
    }
}

/// Reads bit `i` of a packed bit vector.
#[inline]
pub fn bit(words: &[u64], i: usize) -> bool {
    (words[i / 64] >> (i % 64)) & 1 == 1
}
