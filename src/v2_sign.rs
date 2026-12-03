//! Lamport one-time signatures on a single v2 batch digest.
//!
//! Pin each verification-key fingerprint to its trustee, piece, phase and session
//! before use. Each fresh-mode key has one 256-bit private seed. The replay fixture
//! makes these seeds public. The API consumes a signing key when a batch is signed.

use crate::hash::{Digest, Hasher, DIGEST_LEN};
use crate::sample::{fresh_seed, Seed};

const BITS: usize = 8 * DIGEST_LEN;
type PublicPair = [Digest; 2];

pub struct SigningKey {
    context: Digest,
    fingerprint: Digest,
    seed: Seed,
}

#[derive(Clone)]
pub struct VerificationKey {
    context: Digest,
    pairs: Vec<PublicPair>,
}

#[derive(Clone)]
pub struct Signature {
    words: Vec<Digest>,
}

fn secret_word(seed: &Seed, context: &Digest, position: usize, bit: usize) -> Digest {
    let mut h = Hasher::new("pqmix/v2/lamport/secret-word");
    h.bytes(seed)
        .bytes(context)
        .u64(position as u64)
        .u64(bit as u64);
    h.finish()
}

fn public_image(context: &Digest, position: usize, bit: usize, word: &Digest) -> Digest {
    let mut h = Hasher::new("pqmix/v2/lamport/public-image");
    h.bytes(context)
        .u64(position as u64)
        .u64(bit as u64)
        .bytes(word);
    h.finish()
}

fn signed_digest(context: &Digest, fingerprint: &Digest, message: &Digest) -> Digest {
    let mut h = Hasher::new("pqmix/v2/lamport/batch-message");
    h.bytes(context).bytes(fingerprint).bytes(message);
    h.finish()
}

fn bit_at(digest: &Digest, position: usize) -> usize {
    usize::from((digest[position / 8] >> (position % 8)) & 1)
}

/// Generate one distinct signing key for the caller's protocol slot.
pub fn keygen(context: &Digest) -> (SigningKey, VerificationKey) {
    let seed = fresh_seed();
    let pairs = (0..BITS)
        .map(|position| {
            std::array::from_fn(|bit| {
                let word = secret_word(&seed, context, position, bit);
                public_image(context, position, bit, &word)
            })
        })
        .collect();

    let vk = VerificationKey {
        context: *context,
        pairs,
    };
    let sk = SigningKey {
        context: *context,
        fingerprint: vk.fingerprint(),
        seed,
    };
    (sk, vk)
}

impl SigningKey {
    pub fn sign(self, message: &Digest) -> Signature {
        let digest = signed_digest(&self.context, &self.fingerprint, message);
        let words = (0..BITS)
            .map(|position| {
                secret_word(
                    &self.seed,
                    &self.context,
                    position,
                    bit_at(&digest, position),
                )
            })
            .collect();
        Signature { words }
    }
}

impl VerificationKey {
    pub fn context(&self) -> &Digest {
        &self.context
    }

    /// Commit to the context, number of bit positions, and every ordered public image.
    pub fn fingerprint(&self) -> Digest {
        let mut h = Hasher::new("pqmix/v2/lamport/verification-key");
        h.bytes(&self.context).u64(self.pairs.len() as u64);
        for [zero, one] in &self.pairs {
            h.bytes(zero).bytes(one);
        }
        h.finish()
    }

    pub fn verify(&self, message: &Digest, signature: &Signature) -> bool {
        if self.pairs.len() != BITS || signature.words.len() != BITS {
            return false;
        }
        let digest = signed_digest(&self.context, &self.fingerprint(), message);
        self.pairs
            .iter()
            .zip(&signature.words)
            .enumerate()
            .all(|(position, (pair, word))| {
                let bit = bit_at(&digest, position);
                public_image(&self.context, position, bit, word) == pair[bit]
            })
    }

    /// Fixed-width encoding: context, then columns 0 and 1 for each bit in order.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity((1 + 2 * BITS) * DIGEST_LEN);
        out.extend_from_slice(&self.context);
        for [zero, one] in &self.pairs {
            out.extend_from_slice(zero);
            out.extend_from_slice(one);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != (1 + 2 * BITS) * DIGEST_LEN {
            return None;
        }
        let (context, images) = bytes.split_at(DIGEST_LEN);
        let mut pairs = Vec::with_capacity(BITS);
        for pair in images.chunks_exact(2 * DIGEST_LEN) {
            let (zero, one) = pair.split_at(DIGEST_LEN);
            pairs.push([zero.try_into().ok()?, one.try_into().ok()?]);
        }
        Some(Self {
            context: context.try_into().ok()?,
            pairs,
        })
    }
}

impl Signature {
    pub fn as_words(&self) -> &[Digest] {
        &self.words
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.words.concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != BITS * DIGEST_LEN {
            return None;
        }
        let mut words = Vec::with_capacity(BITS);
        for word in bytes.chunks_exact(DIGEST_LEN) {
            words.push(word.try_into().ok()?);
        }
        Some(Self { words })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(label: &[u8]) -> Digest {
        let mut h = Hasher::new("pqmix/v2/lamport/test");
        h.bytes(label);
        h.finish()
    }

    #[test]
    fn signature_verifies_after_public_serialization() {
        let context = fixture(b"trustee 1, piece 0, phase 1");
        let message = fixture(b"synthetic batch commitment");
        let (sk, vk) = keygen(&context);
        let signature = sk.sign(&message);
        let published_key = VerificationKey::from_bytes(&vk.to_bytes()).unwrap();
        let published_signature = Signature::from_bytes(&signature.to_bytes()).unwrap();
        assert_eq!(published_key.context(), &context);
        assert_eq!(published_key.fingerprint(), vk.fingerprint());
        assert_eq!(published_signature.as_words().len(), BITS);
        assert!(published_key.verify(&message, &published_signature));
    }

    #[test]
    fn verification_is_bound_to_key_slot_and_batch() {
        let m = fixture(b"phase-one batch");
        let (sk0, vk0) = keygen(&fixture(b"trustee 0, piece 1, phase 1"));
        let (_, vk1) = keygen(&fixture(b"trustee 1, piece 0, phase 2"));
        let signature = sk0.sign(&m);
        assert_ne!(vk0.fingerprint(), vk1.fingerprint());
        assert!(vk0.verify(&m, &signature));
        assert!(!vk1.verify(&m, &signature));
        assert!(!vk0.verify(&fixture(b"phase-two batch"), &signature));
    }
}
