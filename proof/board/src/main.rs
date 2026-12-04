mod board;
#[cfg(test)]
mod tests;
mod verify;

use anyhow::{ensure, Result};
use board::{Phase, Snapshot};
use clap::{Args, Parser, Subcommand};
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
    #[arg(long)]
    verifier: PathBuf,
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
    VerifyCasts(Common),
    VerifyStage {
        #[command(flatten)]
        args: Common,
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=2))]
        stage: u8,
    },
    VerifyChain(Common),
    VerifyTally {
        #[command(flatten)]
        args: Common,
        #[arg(long)]
        terminal: PathBuf,
        #[arg(long, value_parser = pin)]
        terminal_root: Option<Hash>,
        #[arg(long)]
        opener: PathBuf,
    },
}

fn run(action: Action) -> Result<()> {
    let (args, phase, scope, terminal) = match action {
        Action::Inspect {
            public,
            count,
            phase,
        } => {
            let snap = Snapshot::read(&public, count, phase, None)?;
            let pins: BTreeMap<_, _> = snap.pins.iter().map(|(k, v)| (k, hex::encode(v))).collect();
            println!("{}", serde_json::to_string(&pins)?);
            return Ok(());
        }
        Action::VerifyCasts(args) => (args, Phase::Casts, "casts", None),
        Action::VerifyStage { args, stage } => (args, Phase::Stage(stage), "stage", None),
        Action::VerifyChain(args) => (args, Phase::Chain, "chain", None),
        Action::VerifyTally {
            args,
            terminal,
            terminal_root,
            opener,
        } => (
            args,
            Phase::Chain,
            "tally",
            Some((terminal, terminal_root, opener)),
        ),
    };
    ensure!(
        args.verifier.is_absolute(),
        "trusted receipt verifier requires an absolute path"
    );
    if let Some((_, _, opener)) = &terminal {
        ensure!(
            opener.is_absolute(),
            "trusted terminal verifier requires an absolute path"
        );
    }
    let snapshot = Snapshot::read(&args.public, args.count, phase, Some(&args.roster))?;
    let verified = verify::authenticate(
        &snapshot,
        phase,
        &args.anchor,
        &args.receipts,
        &args.verifier,
    )?;
    if let Some((path, root, opener)) = terminal {
        println!(
            "{}",
            verified.tally(&path, root.as_ref(), &opener, &args.receipts)?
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
    run(Cli::parse().action)
}
