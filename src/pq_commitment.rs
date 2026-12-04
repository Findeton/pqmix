//! Experimental private ballot commitments for a future post-quantum live-proof profile.
//! This module has no shuffle protocol and is separate from the PPATS election archive.
use crate::group::{bytes, invalid};
use std::io::{self, Read};

const OPENING_BYTES: usize = 112; // 896 independent secret bits
const MATRIX_BYTES: usize = 113; // 903 independent Toeplitz diagonals, one reserved top bit
pub const COMMITMENT_BYTES: usize = 64 + MATRIX_BYTES + 1;

pub struct Opening([u8; OPENING_BYTES]);
pub struct Commitment {
    tag: [u8; 64],
    matrix: [u8; MATRIX_BYTES],
    masked: u8,
}

fn tag(election: &[u8; 32], slot: u32, opening: &Opening) -> [u8; 64] {
    let mut state = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(b"pqmix-hiding-v1")
        .to_state();
    state.update(election);
    state.update(&slot.to_le_bytes());
    state.update(&opening.0);
    *state.finalize().as_array()
}

// The bit at row i, column j is seed[i+j]. Compute eight binary inner
// products without materializing the 8-by-896 matrix.
fn extract(opening: &Opening, matrix: &[u8; MATRIX_BYTES]) -> u8 {
    let mut result = 0u8;
    for row in 0..8 {
        let mut parity = 0u8;
        for (&x, window) in opening.0.iter().zip(matrix.windows(2)) {
            let diagonals = u16::from_le_bytes([window[0], window[1]]);
            parity ^= x & (diagonals >> row) as u8;
        }
        result |= ((parity.count_ones() as u8) & 1) << row;
    }
    result
}
impl Commitment {
    /// Requires independent uniform draws for both the opening and matrix for the hiding bound.
    pub fn create(
        election: &[u8; 32],
        slot: u32,
        vote: u8,
        mut entropy: impl Read,
    ) -> io::Result<(Self, Opening)> {
        let opening = Opening(bytes(&mut entropy)?);
        let mut matrix: [u8; MATRIX_BYTES] = bytes(&mut entropy)?;
        matrix[MATRIX_BYTES - 1] &= 0x7f;
        let masked = vote ^ extract(&opening, &matrix);
        Ok((
            Self {
                tag: tag(election, slot, &opening),
                matrix,
                masked,
            },
            opening,
        ))
    }
    pub fn verifies(&self, election: &[u8; 32], slot: u32, vote: u8, opening: &Opening) -> bool {
        use subtle::ConstantTimeEq;
        bool::from(
            self.tag.ct_eq(&tag(election, slot, opening))
                & self.masked.ct_eq(&(vote ^ extract(opening, &self.matrix))),
        )
    }
    pub fn to_bytes(&self) -> [u8; COMMITMENT_BYTES] {
        let mut out = [0; COMMITMENT_BYTES];
        out[..64].copy_from_slice(&self.tag);
        out[64..COMMITMENT_BYTES - 1].copy_from_slice(&self.matrix);
        out[COMMITMENT_BYTES - 1] = self.masked;
        out
    }
    pub fn from_bytes(data: &[u8; COMMITMENT_BYTES]) -> io::Result<Self> {
        let mut tag = [0; 64];
        tag.copy_from_slice(&data[..64]);
        let mut matrix = [0; MATRIX_BYTES];
        matrix.copy_from_slice(&data[64..COMMITMENT_BYTES - 1]);
        if matrix[MATRIX_BYTES - 1] & 0x80 != 0 {
            return Err(invalid("noncanonical extractor seed"));
        }
        Ok(Self {
            tag,
            matrix,
            masked: data[COMMITMENT_BYTES - 1],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::TestTape;
    #[test]
    fn personalized_tag_matches_independent_blake2b_512_vector() {
        let election = std::array::from_fn(|i| i as u8);
        let opening = Opening(std::array::from_fn(|i| i as u8));
        let digest = tag(&election, 0x0102_0304, &opening);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            concat!(
                "f2c5a4eebad72dc4a8aed9fa041691c17b23c0ff563120eb8b450d571519688d",
                "b25fac5df93081c01803d2b919adedde7cc47a58deea9f6b765856e8ee5bf2c1",
            )
        );
    }

    #[test]
    fn extract_matches_bitwise_specification() {
        let mut rng = TestTape::new(19);
        let x = Opening(bytes(&mut rng).unwrap());
        let m = bytes(&mut rng).unwrap();
        let mut expected = 0;
        for i in 0..8 {
            for j in 0..896 {
                let xb = (x.0[j / 8] >> (j % 8)) & 1;
                let entry = (m[(i + j) / 8] >> ((i + j) % 8)) & 1;
                expected ^= (xb & entry) << i;
            }
        }
        assert_eq!(extract(&x, &m), expected);
        let mut edge = [0; OPENING_BYTES];
        edge[111] = 128;
        let mut last = [0; MATRIX_BYTES];
        last[112] = 64;
        assert_eq!(extract(&Opening(edge), &last), 128);
    }
    #[test]
    fn opening_binds_election_slot_label_and_secret() {
        let (c, o) = Commitment::create(&[1; 32], 7, 254, TestTape::new(7)).unwrap();
        let mut encoded = c.to_bytes();
        let c = Commitment::from_bytes(&encoded).unwrap();
        assert!(c.verifies(&[1; 32], 7, 254, &o));
        assert!(!c.verifies(&[2; 32], 7, 254, &o));
        assert!(!c.verifies(&[1; 32], 6, 254, &o));
        assert!(!c.verifies(&[1; 32], 7, 255, &o));
        let mut changed = o;
        changed.0[77] ^= 2;
        assert!(!c.verifies(&[1; 32], 7, 254, &changed));
        encoded[COMMITMENT_BYTES - 2] |= 128;
        assert!(Commitment::from_bytes(&encoded).is_err());
        assert!(Commitment::create(&[0; 32], 0, 0, io::empty()).is_err());
    }
}
