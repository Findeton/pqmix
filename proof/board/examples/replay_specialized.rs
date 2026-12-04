//! Offline conformance for a previously generated synthetic board. The fixture already
//! holds private cast witnesses and trustee opening lists. This helper does no role gating.
use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use pqmix_batch_io::election_argument as argument;
use pqmix_board::{stage::StrictStage, CastBatch};
use pqmix_kem::{
    freeze_terminal, parse_quorum, publish_new, verify_terminal, write_terminal, TerminalHeader,
};
use pqmix_relation::{hash, Hash, KEY_BYTES, MAX_BALLOTS};
use pqmix_specialized::{
    cast::{build_cast, BoardRecord, CastRoster, CastWitness, RegisteredSlots, JOURNAL_BYTES},
    cast_circuit_id, STRICT_REPETITIONS,
};
use serde_json::json;
use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Parser)]
#[command(
    about = "Replay precomputed synthetic fixture witnesses with the strict specialized profile"
)]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Compute exact strict proof lengths for the published board without opening a proof or witness.
    Sizes {
        public: PathBuf,
        count: u32,
        roster: String,
        slots: String,
    },
    /// Prove one exact, already frozen public wire with its previously sampled private witness.
    Cast {
        public: PathBuf,
        count: u32,
        roster: String,
        slots: String,
        slot: u32,
        witness: PathBuf,
        new_proof: PathBuf,
    },
    /// Freeze an ordered terminal ciphertext list and quorum before reading any opening lists.
    TerminalPin {
        public: PathBuf,
        count: u32,
        quorum: String,
    },
    /// Package just the selected pair of already prepared fixture openings under a retained pin.
    Terminal {
        public: PathBuf,
        count: u32,
        quorum: String,
        pin: String,
        first: PathBuf,
        second: PathBuf,
        new_archive: PathBuf,
    },
}

fn decode(s: &str) -> Result<Hash> {
    let mut h = [0; 48];
    hex::decode_to_slice(s, &mut h).context("expected SHA-384 digest")?;
    Ok(h)
}

fn fixed<const N: usize>(p: &Path) -> Result<[u8; N]> {
    let mut f = File::open(p)?;
    ensure!(f.metadata()?.is_file(), "expected a regular fixture file");
    let mut bytes = [0; N];
    f.read_exact(&mut bytes)?;
    ensure!(f.read(&mut [0])? == 0, "trailing fixture bytes");
    Ok(bytes)
}

fn sizes(public: &Path, count: u32, roster: &Hash, slots: &Hash) -> Result<()> {
    let mut casts = CastBatch::open(public, count, roster, slots)?;
    let mut cast_bytes = Vec::with_capacity(count as usize);
    for slot in 0..count {
        let mut file = pqmix_batch_io::open_regular(&public.join(format!("cast-{slot}.journal")))?;
        let mut journal = [0; JOURNAL_BYTES];
        file.read_exact(&mut journal)?;
        ensure!(file.read(&mut [0])? == 0, "trailing cast journal bytes");
        cast_bytes.push(casts.next(slot, &journal)?.proof_len()?);
    }
    casts.finish()?;

    let mut stage_bytes = [0u64; 3];
    let mut candidate_raw_stage_anchors = Vec::with_capacity(stage_bytes.len());
    for (s, bytes) in stage_bytes.iter_mut().enumerate() {
        let stage = StrictStage::open(public, count, s as u8, roster, None)?;
        *bytes = stage.proof_len()?;
        candidate_raw_stage_anchors.push(hex::encode(stage.raw_anchor()));
    }
    let total = cast_bytes
        .iter()
        .chain(&stage_bytes)
        .try_fold(0u64, |sum, &bytes| sum.checked_add(bytes))
        .context("total proof length overflow")?;
    println!(
        "{}",
        json!({"operation":"fixed_board_sizes","count":count,"repetitions":STRICT_REPETITIONS,
        "roster":hex::encode(roster),"slots":hex::encode(slots),"cast_bytes":cast_bytes,
        "stage_bytes":stage_bytes,"candidate_raw_stage_anchors":candidate_raw_stage_anchors,
        "total_proof_bytes":total,"proof_verified":false})
    );
    Ok(())
}

fn cast(
    public: &Path,
    count: u32,
    pin: &Hash,
    slots_pin: &Hash,
    slot: u32,
    witness: &Path,
    out: &Path,
) -> Result<()> {
    ensure!(
        slot < count && (1..=MAX_BALLOTS).contains(&count),
        "invalid frozen slot or count"
    );
    ensure!(
        std::fs::symlink_metadata(out).is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
        "new proof path required"
    );
    let started = Instant::now();
    let session = fixed(&public.join("session.bin"))?;
    let roster = CastRoster::load(public, pin)?;
    let slots = RegisteredSlots::load(public, count, &session, slots_pin)?;
    let row = BoardRecord::load(public, count, slot)?;
    let statement = row.bind(&roster).map_err(anyhow::Error::msg)?;
    let circuit = cast_circuit_id();
    let digest = statement
        .registered_digest(&circuit, &slots)
        .map_err(anyhow::Error::msg)?;
    let witness = CastWitness::load(&statement, witness)?;
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    let proof_start = Instant::now();
    let stats = argument::prove(temp.as_file_mut(), &digest, STRICT_REPETITIONS, |c| {
        Ok(build_cast(c, &statement, &witness).accept)
    })?;
    let proving_seconds = proof_start.elapsed().as_secs_f64();
    ensure!(
        temp.as_file().metadata()?.len() == stats.proof_bytes,
        "strict cast proof length differs"
    );
    temp.as_file().sync_all()?;
    temp.persist_noclobber(out)?;
    File::open(parent)?.sync_all()?;
    println!(
        "{}",
        json!({"operation":"precomputed_fixture_cast","count":count,"slot":slot,"circuit":hex::encode(circuit),
        "statement":hex::encode(digest),"wire_sha384":hex::encode(statement.wire_digest()),
        "journal_sha384":hex::encode(hash(&[statement.journal()])),"stats":stats,
        "proving_seconds":proving_seconds,"total_seconds":started.elapsed().as_secs_f64(),"threads":1})
    );
    Ok(())
}

fn header(public: &Path, count: u32, quorum: &str) -> Result<TerminalHeader> {
    let pk = fixed::<{ 6 * KEY_BYTES }>(&public.join("keys.bin"))?;
    let ids = std::array::from_fn(|i| hash(&[&pk[i * KEY_BYTES..(i + 1) * KEY_BYTES]]));
    Ok(TerminalHeader::new(
        count,
        parse_quorum(quorum)?,
        fixed(&public.join("session.bin"))?,
        ids,
    )?)
}

fn terminal(
    public: &Path,
    h: TerminalHeader,
    pin: &Hash,
    first: &Path,
    second: &Path,
    out: &Path,
) -> Result<()> {
    let board = public.join("board-3.bin");
    ensure!(
        freeze_terminal(&h, File::open(&board)?)? == *pin,
        "terminal phase pin mismatch"
    );
    let mut files = [File::open(first)?, File::open(second)?];
    for f in &files {
        let meta = f.metadata()?;
        ensure!(
            meta.is_file() && meta.len() == 64 * u64::from(h.count),
            "wrong selected trustee fixture length"
        );
    }
    let counts = publish_new(out, |w| {
        write_terminal(&h, pin, File::open(&board)?, w, |_, trustee, _| {
            let index = h
                .quorum
                .iter()
                .position(|&t| usize::from(t - 1) == trustee)
                .ok_or_else(|| io::Error::other("unexpected trustee"))?;
            let mut opening = [0; 64];
            files[index].read_exact(&mut opening)?;
            Ok(opening)
        })
    })?;
    let direct = verify_terminal(File::open(out)?, pin)?;
    ensure!(
        direct.counts == counts,
        "terminal tally differed after reopening"
    );
    println!(
        "{}",
        json!({"operation":"precomputed_fixture_terminal","terminal_root":hex::encode(pin),
        "quorum":direct.quorum,"count":h.count,"counts":counts,"terminal_openings":direct.terminal_openings})
    );
    Ok(())
}

fn main() -> Result<()> {
    match Arguments::parse().command {
        Command::Sizes {
            public,
            count,
            roster,
            slots,
        } => sizes(&public, count, &decode(&roster)?, &decode(&slots)?),
        Command::Cast {
            public,
            count,
            roster,
            slots,
            slot,
            witness,
            new_proof,
        } => cast(
            &public,
            count,
            &decode(&roster)?,
            &decode(&slots)?,
            slot,
            &witness,
            &new_proof,
        ),
        Command::TerminalPin {
            public,
            count,
            quorum,
        } => {
            let h = header(&public, count, &quorum)?;
            let root = freeze_terminal(&h, File::open(public.join("board-3.bin"))?)?;
            println!(
                "{}",
                json!({"terminal_root":hex::encode(root),"count":count,"quorum":quorum})
            );
            Ok(())
        }
        Command::Terminal {
            public,
            count,
            quorum,
            pin,
            first,
            second,
            new_archive,
        } => terminal(
            &public,
            header(&public, count, &quorum)?,
            &decode(&pin)?,
            &first,
            &second,
            &new_archive,
        ),
    }
}
