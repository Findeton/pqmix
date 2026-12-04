//! Verifiable two-board mixnet for bounded, synthetic PPATS elections.
#![forbid(unsafe_code)]
mod archive;
mod election;
mod group;
pub mod pq_commitment;
mod proof;
mod routing;
mod threshold;

pub use archive::{MAX_BALLOTS, MAX_CHOICES};
pub use election::{BoardPin, Tally};
use std::io::{self, Read, Write};

/// The first pin freezes casts. The second authenticates the published tally and all proof bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub input: BoardPin,
    pub publication: BoardPin,
}

struct ArchiveHash<T> {
    io: T,
    hash: blake2b_simd::State,
}
impl<T> ArchiveHash<T> {
    fn new(io: T) -> Self {
        Self {
            io,
            hash: blake2b_simd::Params::new()
                .personal(b"pqmix-archive-v1")
                .to_state(),
        }
    }
    fn digest(&self) -> BoardPin {
        *self.hash.finalize().as_array()
    }
}
impl<T: Read> Read for ArchiveHash<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.io.read(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}
impl<T: Write> Write for ArchiveHash<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.io.write(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.io.flush()
    }
}

/// Run the role simulation with fresh OS randomness. Only the public archive is written.
/// The pins must reach verifiers through an independently authenticated channel.
pub fn run_synthetic(
    votes: &[u8],
    choices: u8,
    archive: impl Write,
) -> io::Result<(Receipt, Tally)> {
    let entropy = io::BufReader::new(std::fs::File::open("/dev/urandom")?);
    run_synthetic_with_entropy(votes, choices, archive, entropy)
}

/// Supply every secret draw from an independent, private entropy stream.
/// Information-theoretic claims require independent uniform bytes throughout.
/// Deterministic seeds, retained tapes and replayed tapes violate that premise.
pub fn run_synthetic_with_entropy(
    votes: &[u8],
    choices: u8,
    archive: impl Write,
    mut entropy: impl Read,
) -> io::Result<(Receipt, Tally)> {
    let mut out = ArchiveHash::new(archive);
    let (input, tally) = election::produce(votes, choices, &mut out, &mut entropy)?;
    Ok((
        Receipt {
            input,
            publication: out.digest(),
        },
        tally,
    ))
}

/// Verify public proofs and openings, and compare every consumed byte to the authenticated publication.
pub fn verify(archive: impl Read, receipt: &Receipt) -> io::Result<Tally> {
    let mut src = ArchiveHash::new(archive);
    let tally = election::verify(&mut src, &receipt.input)?;
    if src.digest() != receipt.publication {
        return Err(group::invalid("publication pin mismatch"));
    }
    Ok(tally)
}

#[cfg(test)]
mod tests;
