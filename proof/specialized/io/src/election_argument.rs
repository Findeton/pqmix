//! Election acceptance policy for the two installed Boolean relations.
use anyhow::{ensure, Context, Result};
use pqmix_relation::Hash;
use pqmix_specialized::{argument, Bit, Circuit};
use std::io::{Read, Write};

pub use argument::Stats;

// The PQMB3FS1 view preimage includes the magic, view tag, repetitions, statement,
// salt, round, party, seed, blinder, event count and output around its packed events.
const VIEW_FRAMING_BYTES: u64 = 8 + 5 + 2 + 48 + 48 + 2 + 1 + 64 + 64 + 8 + 1;

fn require_view_domain(inputs: u64, ands: u64) -> Result<()> {
    let events = inputs.checked_add(ands).context("view event count overflow")?;
    let view_bytes = VIEW_FRAMING_BYTES + events.div_ceil(8);
    // ML-KEM-1024 PRF(seed || index) and J(z || ciphertext) use raw SHAKE256.
    ensure!(
        view_bytes != 33 && view_bytes != 1_600,
        "election view length overlaps a FIPS 203 SHAKE256 input"
    );
    Ok(())
}

pub fn proof_bytes(repetitions: u16, inputs: u64, ands: u64) -> Result<u64> {
    require_view_domain(inputs, ands)?;
    argument::proof_bytes(repetitions, inputs, ands)
}

fn guarded<F>(build: F) -> impl Fn(&mut Circuit<'_>) -> Result<Bit>
where
    F: Fn(&mut Circuit<'_>) -> Result<Bit>,
{
    move |c| {
        let output = build(c)?;
        let counts = c.counts();
        // Use the local circuit shape before the engine finalizes any view hash.
        require_view_domain(counts.inputs, counts.ands)?;
        Ok(output)
    }
}

pub fn prove<W, F>(out: W, statement: &Hash, repetitions: u16, build: F) -> Result<Stats>
where
    W: Write,
    F: Fn(&mut Circuit<'_>) -> Result<Bit>,
{
    argument::prove(out, statement, repetitions, guarded(build))
}

pub fn verify<R, F>(proof: R, statement: &Hash, repetitions: u16, build: F) -> Result<Stats>
where
    R: Read,
    F: Fn(&mut Circuit<'_>) -> Result<Bit>,
{
    argument::verify(proof, statement, repetitions, guarded(build))
}
