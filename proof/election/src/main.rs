mod disk;
mod lifecycle;
mod pins;
mod protocol;

use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use pins::Pins;
use protocol::{Proving, PublicTools};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    version,
    about = "Fixed-board synthetic research election with gated local Rust roles"
)]
struct Cli {
    #[arg(long, global = true)]
    board: Option<PathBuf>,
    #[arg(long, global = true)]
    prover: Option<PathBuf>,
    #[arg(long, global = true)]
    fixture: Option<PathBuf>,
    #[arg(long, global = true)]
    guest: Option<PathBuf>,
    #[arg(long, global = true)]
    opener: Option<PathBuf>,
    #[arg(long, global = true)]
    pins: Option<PathBuf>,
    /// Optional directory of untrusted public receipts for an honest proposal.
    #[arg(long, global = true)]
    receipt_cache: Option<PathBuf>,
    /// Abort on a cache miss without starting a prover.
    #[arg(long, global = true, requires = "receipt_cache")]
    cache_only: bool,
    /// Authorize a local research replay from explicitly synthetic self-pins.
    #[arg(long, global = true)]
    synthetic_pins: bool,
    #[command(subcommand)]
    action: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Generate independent role keys and fixed synthetic credential handles only.
    Register {
        state: PathBuf,
        roles: PathBuf,
        #[arg(long)]
        count: u32,
    },
    /// Adopt an independently authenticated registration without any role keys.
    AdoptRegistration {
        state: PathBuf,
        registration: PathBuf,
    },
    /// Calculate candidate pins from a publication. Authority stays synthetic.
    Inspect {
        bundle: PathBuf,
        #[arg(long)]
        count: u32,
        #[arg(long,value_parser=clap::value_parser!(u8).range(0..=3))]
        last_board: Option<u8>,
        #[arg(long)]
        quorum: Option<String>,
    },
    /// Form and prove new synthetic casts under the authorized fixed registration.
    ProposeCasts {
        state: PathBuf,
        #[arg(long)]
        choices: Option<PathBuf>,
    },
    /// Admit all fixed cast slots after receipt and header verification.
    AdmitCasts { state: PathBuf, proposal: PathBuf },
    /// Bind the honest mixer key to its authorized predecessor, verify, and propose once.
    Mix {
        state: PathBuf,
        #[arg(long,value_parser=clap::value_parser!(u8).range(0..=2))]
        stage: u8,
        #[arg(long)]
        role: PathBuf,
    },
    /// Admit a whole honest or externally submitted stage against external pins.
    AdmitStage {
        state: PathBuf,
        proposal: PathBuf,
        #[arg(long,value_parser=clap::value_parser!(u8).range(0..=2))]
        stage: u8,
    },
    /// Verify the entire chain and authorized quorum before accessing either trustee.
    Release {
        state: PathBuf,
        #[arg(long)]
        first_trustee: PathBuf,
        #[arg(long)]
        second_trustee: PathBuf,
    },
    /// Durably stop an idle session and retire locally provisioned roles.
    Abort { state: PathBuf },
    /// Retire all locally managed roles and remove interrupted private stage scratch.
    Retire { state: PathBuf },
    /// Custodian cleanup of one exactly identified registered role in a terminal session.
    RetireRole {
        state: PathBuf,
        role: PathBuf,
        #[arg(long,value_parser=clap::value_parser!(u8).range(0..=5))]
        role_index: u8,
    },
    /// Read only a released public-plus-receipts bundle and independently retained pins.
    Verify { bundle: PathBuf },
}
impl Cli {
    fn evidence<'a>(&'a self, dirs: &[&'a Path]) -> Vec<&'a Path> {
        dirs.iter()
            .copied()
            .chain(self.receipt_cache.as_deref())
            .collect()
    }
    fn external_pins(&self, dirs: &[&Path]) -> Result<Pins> {
        Pins::read(
            self.pins.as_deref().context("--pins required")?,
            self.synthetic_pins,
            &self.evidence(dirs),
        )
    }
    fn tools(&self, dirs: &[&Path]) -> Result<PublicTools> {
        let evidence = self.evidence(dirs);
        let dirs = evidence.as_slice();
        Ok(PublicTools {
            board: disk::executable(self.board.as_deref(), dirs)?,
            host: disk::executable(self.prover.as_deref(), dirs)?,
        })
    }
    fn local(&self, dirs: &[&Path]) -> Result<Proving> {
        let evidence = self.evidence(dirs);
        let dirs = evidence.as_slice();
        ensure!(
            std::env::var_os("RISC0_DEV_MODE").is_none(),
            "unset RISC0_DEV_MODE"
        );
        let cache = self
            .receipt_cache
            .as_ref()
            .map(|path| {
                disk::real_dir(path)?;
                Ok::<_, anyhow::Error>(path.canonicalize()?)
            })
            .transpose()?;
        let live = if self.cache_only {
            ensure!(
                cache.is_some(),
                "cache-only requires a public receipt cache"
            );
            None
        } else {
            let r = std::env::var_os("PQMIX_R0VM")
                .context("set PQMIX_R0VM to the trusted local prover")?;
            let guest = self.guest.as_deref().context("--guest required")?;
            ensure!(guest.is_absolute(), "guest path must be absolute");
            let guest = guest.canonicalize()?;
            for dir in dirs {
                if dir.exists() {
                    ensure!(
                        !guest.starts_with(dir.canonicalize()?),
                        "guest inside election data"
                    );
                }
            }
            Some((guest, disk::executable(Some(Path::new(&r)), dirs)?))
        };
        Ok(Proving {
            fixture: disk::executable(self.fixture.as_deref(), dirs)?,
            live,
            cache,
        })
    }

    fn run(&self) -> Result<Value> {
        match &self.action {
            Action::Register {
                state,
                roles,
                count,
            } => {
                let t = disk::executable(self.fixture.as_deref(), &[state, roles])?;
                protocol::register(state, roles, *count, &t)
            }
            Action::AdoptRegistration {
                state,
                registration,
            } => {
                let dirs = [state.as_path(), registration.as_path()];
                protocol::adopt(state, registration, &self.external_pins(&dirs)?)
            }
            Action::Inspect {
                bundle,
                count,
                last_board,
                quorum,
            } => {
                let b = if last_board.is_some() {
                    Some(disk::executable(self.board.as_deref(), &[bundle])?)
                } else {
                    None
                };
                Ok(serde_json::to_value(pins::candidate(
                    b.as_deref(),
                    &bundle.join("public"),
                    *count,
                    *last_board,
                    quorum.as_deref(),
                )?)?)
            }
            Action::ProposeCasts { state, choices } => {
                let d = [state.as_path()];
                protocol::propose(
                    state,
                    &self.external_pins(&d)?,
                    &self.tools(&d)?,
                    &self.local(&d)?,
                    None,
                    choices.as_deref(),
                )
            }
            Action::Mix { state, stage, role } => {
                let d = [state.as_path(), role.as_path()];
                protocol::propose(
                    state,
                    &self.external_pins(&d)?,
                    &self.tools(&d)?,
                    &self.local(&d)?,
                    Some((*stage, role)),
                    None,
                )
            }
            Action::AdmitCasts { state, proposal }
            | Action::AdmitStage {
                state, proposal, ..
            } => {
                let n = match self.action {
                    Action::AdmitStage { stage, .. } => stage + 1,
                    _ => 0,
                };
                let d = [state.as_path(), proposal.as_path()];
                protocol::admit(
                    state,
                    proposal,
                    n,
                    &self.external_pins(&d)?,
                    &self.tools(&d)?,
                )
            }
            Action::Release {
                state,
                first_trustee,
                second_trustee,
            } => {
                let d = [
                    state.as_path(),
                    first_trustee.as_path(),
                    second_trustee.as_path(),
                ];
                let f = disk::executable(self.fixture.as_deref(), &d)?;
                let o = disk::executable(self.opener.as_deref(), &d)?;
                protocol::release(
                    state,
                    &self.external_pins(&d)?,
                    &self.tools(&d)?,
                    &f,
                    &o,
                    [first_trustee, second_trustee],
                )
            }
            Action::Abort { state } => {
                lifecycle::abort(state)?;
                Ok(serde_json::json!({"session":"stopped"}))
            }
            Action::Retire { state } => {
                lifecycle::retired_cleanup(state, None)?;
                Ok(serde_json::json!({"retirement":"complete"}))
            }
            Action::RetireRole {
                state,
                role,
                role_index,
            } => {
                lifecycle::retired_cleanup(state, Some((role, usize::from(*role_index))))?;
                Ok(serde_json::json!({"retirement":"complete"}))
            }
            Action::Verify { bundle } => {
                let d = [bundle.as_path()];
                let o = disk::executable(self.opener.as_deref(), &d)?;
                protocol::verify(bundle, &self.external_pins(&d)?, &self.tools(&d)?, &o)
            }
        }
    }
}
fn main() {
    match Cli::parse().run() {
        Ok(v) => println!("{}", v),
        Err(err) => {
            eprintln!("pqmix-election: {err}");
            std::process::exit(1);
        }
    }
}
#[cfg(test)]
mod tests;
