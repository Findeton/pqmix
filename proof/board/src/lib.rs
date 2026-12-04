//! Proof-profile dispatch and authenticated input for the strict synthetic cast verifier.
pub mod stage;
use anyhow::{anyhow, ensure, Context, Result};
use clap::ValueEnum;
use pqmix_batch_io::election_argument as argument;
pub use pqmix_batch_io::validate_mlkem1024_public_key;
use pqmix_relation::{hash, Hash, CAST_WIDTH, KEY_BYTES, MAX_BALLOTS};
use pqmix_specialized::{
    cast::{build_cast, CastRoster, CastStatement, CastWitness, FIXTURE_BYTES, INPUT_BITS},
    cast_circuit_id, Circuit, STRICT_REPETITIONS,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum CastProfile {
    #[default]
    Risc0,
    Specialized,
    SpecializedBatch,
}

impl CastProfile {
    pub fn is_legacy(&self) -> bool {
        *self == Self::Risc0
    }

    pub fn is_batched(self) -> bool {
        self == Self::SpecializedBatch
    }

    pub fn require_circuits(self, cast: Option<&Hash>, batch: Option<&Hash>) -> Result<()> {
        ensure!(
            cast.copied() == (!self.is_legacy()).then(cast_circuit_id),
            "registered --cast-circuit differs from selected verifier"
        );
        ensure!(
            batch.copied() == self.is_batched().then(pqmix_specialized::batch_circuit_id),
            "registered --batch-circuit differs from selected verifier"
        );
        Ok(())
    }

    pub fn batch_pin(self) -> Option<String> {
        self.is_batched()
            .then(|| hex::encode(pqmix_specialized::batch_circuit_id()))
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Risc0 => "risc0",
            Self::Specialized => "specialized",
            Self::SpecializedBatch => "specialized-batch",
        }
    }

    pub fn circuit_pin(self) -> Option<String> {
        match self {
            Self::Risc0 => None,
            Self::Specialized | Self::SpecializedBatch => Some(hex::encode(cast_circuit_id())),
        }
    }

    /// A verifier running different cast code cannot reuse a specialized phase authorization.
    /// The historical RISC Zero phase anchors retain their original encoding.
    pub fn phase_pin(self, phase: &str, digest: &Hash) -> Hash {
        match self {
            Self::SpecializedBatch => hash(&[
                b"pqmix/board/v1/specialized-batch-phase",
                &cast_circuit_id(),
                &pqmix_specialized::batch_circuit_id(),
                &STRICT_REPETITIONS.to_be_bytes(),
                &(phase.len() as u32).to_be_bytes(),
                phase.as_bytes(),
                digest,
            ]),
            Self::Risc0 => *digest,
            Self::Specialized => hash(&[
                b"pqmix/board/v1/specialized-cast-phase",
                &cast_circuit_id(),
                &STRICT_REPETITIONS.to_be_bytes(),
                &(phase.len() as u32).to_be_bytes(),
                phase.as_bytes(),
                digest,
            ]),
        }
    }
}
fn file(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    ensure!(f.metadata()?.is_file(), "expected regular public file");
    Ok(f)
}
fn fixed(path: &Path, len: usize) -> Result<Vec<u8>> {
    let mut f = file(path)?;
    ensure!(
        f.metadata()?.len() == len as u64,
        "incorrect public field width"
    );
    let mut v = vec![0; len];
    f.read_exact(&mut v)?;
    ensure!(f.read(&mut [0])? == 0, "trailing public field");
    Ok(v)
}

/// Reused across consecutive slots. The precast handle registration and roster pins
/// come from the verifier's authority. All subsequent statements use these same constants.
pub struct CastBatch {
    roster: CastRoster,
    slots_pin: Hash,
    credentials: Vec<[u8; 32]>,
    board: BufReader<File>,
    next: Option<u32>,
}
impl CastBatch {
    pub fn open(public: &Path, count: u32, roster_pin: &Hash, slots_pin: &Hash) -> Result<Self> {
        ensure!(
            (1..=MAX_BALLOTS).contains(&count),
            "invalid fixed cast count"
        );
        let session: [u8; 32] = fixed(&public.join("session.bin"), 32)?
            .as_slice()
            .try_into()?;
        let raw = fixed(&public.join("keys.bin"), 6 * KEY_BYTES)?;
        let keys = std::array::from_fn(|i| raw[i * KEY_BYTES..(i + 1) * KEY_BYTES].to_vec());
        let raw = fixed(&public.join("tag-commitments.bin"), 144)?;
        let commitments = std::array::from_fn(|i| raw[i * 48..(i + 1) * 48].try_into().unwrap());
        let roster = CastRoster::authenticate(&session, &keys, &commitments, roster_pin)
            .map_err(|e| anyhow!(e))?;
        let raw = fixed(&public.join("credentials.bin"), 32 * count as usize)?;
        ensure!(
            hash(&[
                b"pqmix/board/v1/credentials",
                &session,
                &count.to_be_bytes(),
                &raw
            ]) == *slots_pin,
            "credential registration differs from its external pin"
        );
        let credentials: Vec<[u8; 32]> = raw
            .chunks_exact(32)
            .map(|s| s.try_into().unwrap())
            .collect();
        ensure!(
            credentials.iter().collect::<HashSet<_>>().len() == count as usize,
            "duplicate registered credential"
        );
        let board = file(&public.join("board-0.bin"))?;
        ensure!(
            board.metadata()?.len() == u64::from(count) * CAST_WIDTH as u64,
            "incorrect cast board width"
        );
        Ok(Self {
            roster,
            slots_pin: *slots_pin,
            credentials,
            board: BufReader::new(board),
            next: Some(0),
        })
    }

    pub fn next(&mut self, slot: u32, journal: &[u8]) -> Result<StrictCast<'_>> {
        ensure!(
            Some(slot) == self.next,
            "incomplete or reordered cast batch"
        );
        let credential = self
            .credentials
            .get(slot as usize)
            .context("slot outside registered list")?;
        // A failed read or statement check poisons this pass. The caller can start a new snapshot.
        self.next = None;
        let mut row = [0; CAST_WIDTH];
        self.board.read_exact(&mut row)?;
        let bound = CastStatement::from_board(&self.roster, slot, credential, &row, journal)
            .map_err(|e| anyhow!(e))?;
        let fs = bound.transcript_digest(&cast_circuit_id(), &self.slots_pin);
        self.next = Some(slot + 1);
        Ok(StrictCast { bound, fs })
    }

    pub fn finish(mut self) -> Result<()> {
        ensure!(
            self.next == Some(self.credentials.len() as u32) && self.board.read(&mut [0])? == 0,
            "incomplete or changing cast board"
        );
        Ok(())
    }
}

pub struct StrictCast<'a> {
    bound: CastStatement<'a>,
    fs: Hash,
}
impl StrictCast<'_> {
    /// Compute the exact serialized extent from public circuit constants before copying untrusted files.
    pub fn proof_len(&self) -> Result<u64> {
        let mut c = Circuit::new();
        build_cast(&mut c, &self.bound, &CastWitness::dummy());
        let counts = c.counts();
        ensure!(
            counts.inputs == INPUT_BITS as u64,
            "unexpected cast input count"
        );
        argument::proof_bytes(STRICT_REPETITIONS, counts.inputs, counts.ands)
    }

    pub fn prove(&self, private: &[u8], out: &mut File) -> Result<()> {
        ensure!(private.len() == FIXTURE_BYTES, "wrong cast witness size");
        let witness = CastWitness::from_fixture(&self.bound, private).map_err(|e| anyhow!(e))?;
        argument::prove(BufWriter::new(out), &self.fs, STRICT_REPETITIONS, |c| {
            Ok(build_cast(c, &self.bound, &witness).accept)
        })?;
        Ok(())
    }

    pub fn verify(&self, proof: File) -> Result<()> {
        ensure!(proof.metadata()?.is_file(), "expected regular cast proof");
        let len = proof.metadata()?.len();
        let dummy = CastWitness::dummy();
        let stats = argument::verify(BufReader::new(proof), &self.fs, STRICT_REPETITIONS, |c| {
            Ok(build_cast(c, &self.bound, &dummy).accept)
        })?;
        ensure!(
            stats.inputs == INPUT_BITS as u64 && len == stats.proof_bytes,
            "wrong cast proof length or shape"
        );
        Ok(())
    }

    pub fn witness_len(&self) -> usize {
        FIXTURE_BYTES
    }
}
