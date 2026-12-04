mod board;
#[cfg(test)]
mod tests;
mod verify;

use anyhow::{ensure, Result};
use board::{Phase, Snapshot};
use clap::{Args, Parser, Subcommand};
use pqmix_board::CastProfile;
use pqmix_relation::{Hash, MAX_BALLOTS};
use std::{collections::BTreeMap, path::PathBuf};

fn pin(text: &str) -> std::result::Result<Hash, String> {
    let mut data = [0; 48];
    hex::decode_to_slice(text, &mut data)
        .map_err(|_| "expected a 96-character SHA-384 hexadecimal digest".to_owned())?;
    Ok(data)
}

#[derive(Parser)]
#[command(
    name = "pqmix-board",
    about = "Inspect or verify a fixed synthetic ML-KEM-1024 board"
)]
struct Cli {
    /// Select the externally authorized cast proof profile for the whole board.
    #[arg(long, global = true, value_enum)]
    cast_profile: Option<CastProfile>,
    #[command(subcommand)]
    action: Action,
}

#[derive(Args)]
struct Common {
    public: PathBuf,
    receipts: PathBuf,
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=MAX_BALLOTS as i64))]
    count: u32,
    #[arg(long, value_parser = pin)]
    roster: Hash,
    #[arg(long, value_parser = pin)]
    anchor: Hash,
    /// Independently registered cast circuit for the two specialized profiles.
    #[arg(long, value_parser=pin)]
    cast_circuit: Option<Hash>,
    /// Independently registered whole-stage circuit for the specialized-batch profile.
    #[arg(long, value_parser=pin)]
    batch_circuit: Option<Hash>,
    /// Independently authenticated precast credential-list digest for specialized casts.
    #[arg(long, value_parser = pin)]
    slots: Option<Hash>,
}

#[derive(Args)]
struct WithRows {
    #[command(flatten)]
    common: Common,
    #[arg(long)]
    verifier: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Action {
    Inspect {
        public: PathBuf,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=MAX_BALLOTS as i64))]
        count: u32,
        #[arg(long, default_value = "chain")]
        phase: Phase,
    },
    VerifyCasts {
        #[command(flatten)]
        args: Common,
        #[arg(long)]
        verifier: Option<PathBuf>,
    },
    VerifyStage {
        #[command(flatten)]
        args: WithRows,
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=2))]
        stage: u8,
    },
    VerifyChain(WithRows),
    VerifyTally {
        #[command(flatten)]
        args: WithRows,
        #[arg(long)]
        terminal: PathBuf,
        /// Independently authorized terminal ciphertext list and trustee pair.
        #[arg(long, value_parser = pin)]
        terminal_root: Hash,
        #[arg(long)]
        opener: PathBuf,
    },
}

fn run(action: Action, profile: CastProfile) -> Result<()> {
    let (args, verifier, phase, scope, terminal) = match action {
        Action::Inspect {
            public,
            count,
            phase,
        } => {
            let mut snap = Snapshot::read(&public, count, phase, None)?;
            snap.bind_profile(profile);
            let mut pins: BTreeMap<_, _> = snap
                .pins
                .iter()
                .map(|(k, v)| (k.as_str(), hex::encode(v)))
                .collect();
            if let Some(id) = profile.circuit_pin() {
                pins.insert("cast_circuit", id);
            }
            if let Some(id) = profile.batch_pin() {
                pins.insert("batch_circuit", id);
            }
            println!("{}", serde_json::to_string(&pins)?);
            return Ok(());
        }
        Action::VerifyCasts { args, verifier } => (args, verifier, Phase::Casts, "casts", None),
        Action::VerifyStage { args, stage } => (
            args.common,
            args.verifier,
            Phase::Stage(stage),
            "stage",
            None,
        ),
        Action::VerifyChain(args) => (args.common, args.verifier, Phase::Chain, "chain", None),
        Action::VerifyTally {
            args,
            terminal,
            terminal_root,
            opener,
        } => (
            args.common,
            args.verifier,
            Phase::Chain,
            "tally",
            Some((terminal, terminal_root, opener)),
        ),
    };
    profile.require_circuits(args.cast_circuit.as_ref(), args.batch_circuit.as_ref())?;
    if matches!(phase, Phase::Stage(_)) {
        ensure!(
            args.slots.is_none(),
            "row-stage verification uses roster, circuit and phase anchors"
        );
    }
    ensure!(
        !profile.is_batched() || verifier.is_none(),
        "the full specialized profile uses its two registered circuits"
    );
    if !profile.is_batched() && (phase != Phase::Casts || profile.is_legacy()) {
        ensure!(
            verifier.is_some(),
            "the selected profile requires an explicit RISC Zero --verifier"
        );
    }
    if let Some((_, _, opener)) = &terminal {
        ensure!(
            opener.is_absolute(),
            "trusted terminal verifier requires an absolute path"
        );
    }
    let mut snapshot = Snapshot::read(&args.public, args.count, phase, Some(&args.roster))?;
    snapshot.bind_profile(profile);
    let verified = verify::authenticate_profile(
        &snapshot,
        phase,
        &args.anchor,
        &args.receipts,
        verifier.as_deref(),
        profile,
        args.slots.as_ref(),
    )?;
    if let Some((path, root, opener)) = terminal {
        println!(
            "{}",
            verified.tally(&path, &root, &opener, &args.receipts)?
        );
    }
    println!(
        "scope={scope} count={} phase={} receipt_verification=pass",
        args.count,
        phase.label()
    );
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    run(
        cli.action,
        cli.cast_profile.unwrap_or(CastProfile::SpecializedBatch),
    )
}
