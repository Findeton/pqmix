//! Fixed Boolean relations for the public pqmix ML-KEM-1024 wire profile.
pub mod argument;
pub mod batch;
pub mod cast;
pub mod circuit;
pub mod mlkem;
pub mod symmetric;
pub use circuit::{Bit, Byte, Circuit, Counts, GateEngine, Shares};
pub const STRICT_REPETITIONS: u16 = 512;
fn digest_from_build(s: &str) -> [u8; 48] {
    let mut out = [0; 48];
    hex::decode_to_slice(s, &mut out).expect("build-time profile identifier");
    out
}
pub fn cast_circuit_id() -> [u8; 48] {
    digest_from_build(env!("PQMIX_CAST_PROFILE"))
}
pub fn batch_circuit_id() -> [u8; 48] {
    digest_from_build(env!("PQMIX_BATCH_PROFILE"))
}
pub fn batch_statement_digest(frozen: &batch::FrozenStage<'_>) -> [u8; 48] {
    pqmix_relation::hash(&[
        b"pqmix/specialized/proof-of-batch/v1\0",
        &batch_circuit_id(),
        &frozen.statement(),
    ])
}
