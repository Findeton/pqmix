use crate::board::{eof, exact_file, regular, width, Phase, Snapshot};
use anyhow::{ensure, Context, Result};
use pqmix_board::{CastBatch, CastProfile};
use pqmix_relation::{hash, Hash};
use serde::Deserialize;
use sha2::{Digest, Sha384};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

const MAX_RECEIPT: u64 = 256 * 1024 * 1024;

pub(crate) fn trusted_binary(path: &Path, public: &Path, receipts: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "trusted verifier must use an absolute path"
    );
    let target = path
        .canonicalize()
        .with_context(|| format!("resolve verifier {}", path.display()))?;
    let metadata = fs::metadata(&target)?;
    ensure!(metadata.is_file(), "verifier is not a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o111 != 0,
            "verifier is not executable"
        );
    }
    for evidence in [public, receipts] {
        ensure!(
            !target.starts_with(evidence.canonicalize()?),
            "trusted verifier must be outside the evidence directories"
        );
    }
    Ok(target)
}

fn checked_output(command: &mut Command, limit: u64) -> Result<Vec<u8>> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .context("start trusted local verifier")?;
    let mut raw = Vec::new();
    let read = child
        .stdout
        .take()
        .context("verifier output pipe")?
        .take(limit + 1)
        .read_to_end(&mut raw);
    if read.is_err() || raw.len() as u64 > limit {
        let _ = child.kill();
        let _ = child.wait();
        read?;
        anyhow::bail!("verifier output exceeded profile limit");
    }
    ensure!(child.wait()?.success(), "trusted verifier rejected input");
    Ok(raw)
}

struct Receipts<'a> {
    verifier: &'a Path,
    dir: &'a Path,
    scratch: TempDir,
}

impl Receipts<'_> {
    fn verify(&self, name: &str, expected: &[u8]) -> Result<()> {
        let receipt = self.dir.join(format!("{name}.receipt"));
        let metadata = regular(&receipt)
            .with_context(|| format!("missing or invalid receipt: {name}"))?
            .metadata()?;
        ensure!(
            metadata.len() > 0 && metadata.len() <= MAX_RECEIPT,
            "receipt outside profile size"
        );
        let journal = self.scratch.path().join("expected.journal");
        let mut file = fs::File::create(&journal)?;
        file.write_all(expected)?;
        drop(file);
        // The host independently reopens bounded files and pins the image and journal.
        let result = checked_output(
            Command::new(self.verifier)
                .arg("verify")
                .arg(&journal)
                .arg(&receipt),
            64,
        )
        .with_context(|| format!("cryptographic verification failed: {name}"))?;
        ensure!(
            result == b"proof_verification=pass\n",
            "missing cryptographic verification acknowledgement: {name}"
        );
        Ok(())
    }
}

// This type is constructed only after all real receipts in the named phase pass.
pub(crate) struct Verified<'a> {
    snapshot: &'a Snapshot,
    phase: Phase,
}

#[cfg(test)]
pub(crate) fn authenticate<'a>(
    snapshot: &'a Snapshot,
    phase: Phase,
    pin: &Hash,
    receipts: &Path,
    verifier: &Path,
) -> Result<Verified<'a>> {
    authenticate_profile(
        snapshot,
        phase,
        pin,
        receipts,
        Some(verifier),
        CastProfile::Risc0,
        None,
    )
}

pub(crate) fn authenticate_profile<'a>(
    snapshot: &'a Snapshot,
    phase: Phase,
    pin: &Hash,
    receipts: &Path,
    verifier: Option<&Path>,
    profile: CastProfile,
    slots: Option<&Hash>,
) -> Result<Verified<'a>> {
    ensure!(
        !profile.is_legacy() || slots.is_none(),
        "--slots selects the specialized cast registration"
    );
    snapshot.require_pin(phase, pin)?;
    let specialized = !profile.is_legacy() && matches!(phase, Phase::Casts | Phase::Chain);
    if profile.is_batched() {
        pqmix_board::stage::check_layout(&snapshot.public, receipts, snapshot.count)?;
    }
    let mut casts = if specialized {
        let slots = slots.context(
            "specialized cast verification requires independently authenticated --slots",
        )?;
        Some(CastBatch::open(
            &snapshot.public,
            snapshot.count,
            &snapshot.roster.digest,
            slots,
        )?)
    } else {
        None
    };
    let verifier = if !profile.is_batched() && (phase != Phase::Casts || !specialized) {
        Some(trusted_binary(
            verifier.context("RISC Zero verification requires --verifier")?,
            &snapshot.public,
            receipts,
        )?)
    } else {
        None
    };
    let checker = match verifier.as_deref() {
        Some(v) => Some(Receipts {
            verifier: v,
            dir: receipts,
            scratch: tempfile::tempdir()?,
        }),
        None => None,
    };
    let mut verify_slot = |name: &str, statement: &[u8]| -> Result<()> {
        if let (Some(casts), Some(slot)) = (casts.as_mut(), name.strip_prefix("cast-")) {
            let cast = casts.next(slot.parse()?, statement)?;
            return cast
                .verify(regular(&receipts.join(format!("{name}.receipt")))?)
                .with_context(|| format!("specialized cast proof rejected at slot {slot}"));
        }
        checker
            .as_ref()
            .context("no legacy verifier for this phase")?
            .verify(name, statement)
    };
    if profile.is_batched() {
        if matches!(phase, Phase::Casts | Phase::Chain) {
            snapshot.visit_statements(Phase::Casts, &mut verify_slot)?;
        }
        let stages = match phase {
            Phase::Casts => 0..0,
            Phase::Chain => 0..3,
            Phase::Stage(s) => s..s + 1,
            Phase::Board(_) => anyhow::bail!("a board root cannot certify a stage"),
        };
        for s in stages {
            let before = snapshot.boards[&s].root;
            let after = snapshot.boards[&(s + 1)].root;
            let raw = pqmix_specialized::batch::stage_anchor(
                &snapshot.roster.digest,
                s,
                snapshot.count,
                &before,
                &after,
            );
            let batch = pqmix_board::stage::StrictStage::open(
                &snapshot.public,
                snapshot.count,
                s,
                &snapshot.roster.digest,
                Some(&raw),
            )?;
            batch.verify(regular(&receipts.join(pqmix_board::stage::proof_name(s)))?)?;
        }
    } else {
        snapshot.visit_statements(phase, &mut verify_slot)?;
    }
    if let Some(casts) = casts {
        casts.finish()?;
    }
    Ok(Verified { snapshot, phase })
}

pub(crate) struct TerminalPin {
    pub(crate) root: Hash,
    pub(crate) quorum: String,
}

pub(crate) fn terminal_pin(path: &Path, snapshot: &Snapshot) -> Result<TerminalPin> {
    let width = width(3)?;
    let mut stream = exact_file(path, 335 + u64::from(snapshot.count) * (width as u64 + 128))?;
    let mut header = [0; 335];
    stream.read_exact(&mut header)?;
    ensure!(
        &header[..9] == b"PQMXKEM\x01\x01" && header[9..13] == snapshot.count.to_be_bytes(),
        "terminal version, suite or count differs"
    );
    let a = header[13];
    let b = header[14];
    ensure!(
        (1..=3).contains(&a) && (1..=3).contains(&b) && a < b,
        "unknown terminal quorum"
    );
    ensure!(
        header[15..47] == snapshot.roster.session,
        "terminal election differs"
    );
    for (id, recorded) in snapshot
        .roster
        .ids
        .iter()
        .zip(header[47..].chunks_exact(48))
    {
        ensure!(id == recorded, "terminal key roster differs");
    }
    let mut state = Sha384::new();
    state.update(b"pqmix/terminal-board/v1");
    state.update(header);
    let mut row = vec![0; width];
    let board = snapshot.boards.get(&3).context("missing final board")?;
    for (i, expected) in board.hashes.iter().enumerate() {
        stream.read_exact(&mut row)?;
        ensure!(
            &hash(&[&row]) == expected,
            "terminal ciphertext differs at slot {i}"
        );
        state.update(&row);
        stream.read_exact(&mut [0; 128])?;
    }
    eof(&mut stream)?;
    Ok(TerminalPin {
        root: state.finalize().into(),
        quorum: format!("{a}{b}"),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalResult {
    terminal_openings: String,
    terminal_root: String,
    ballots: u32,
    counts: [u32; 3],
    quorum: String,
    cast_proofs_verified: bool,
    shuffle_proofs_verified: bool,
}

fn check_result(raw: &[u8], pin: &TerminalPin, n: u32) -> Result<[u32; 3]> {
    let reply: TerminalResult = serde_json::from_slice(raw)?;
    let sum: u64 = reply.counts.into_iter().map(u64::from).sum();
    ensure!(
        reply.terminal_openings == "verified"
            && reply.terminal_root == hex::encode(pin.root)
            && reply.quorum == pin.quorum
            && reply.ballots == n
            && sum == u64::from(n)
            && !reply.cast_proofs_verified
            && !reply.shuffle_proofs_verified,
        "terminal verifier did not confirm this board and quorum"
    );
    Ok(reply.counts)
}

impl Verified<'_> {
    pub(crate) fn tally(
        &self,
        path: &Path,
        expected: Option<&Hash>,
        opener: &Path,
        receipts: &Path,
    ) -> Result<serde_json::Value> {
        ensure!(
            self.phase == Phase::Chain,
            "a tally requires the fully verified chain"
        );
        let opener = trusted_binary(opener, &self.snapshot.public, receipts)?;
        let pin = terminal_pin(path, self.snapshot)?;
        if let Some(expected) = expected {
            ensure!(
                *expected == pin.root,
                "terminal release differs from independently pinned terminal root"
            );
        }
        let raw = checked_output(
            Command::new(opener)
                .arg("verify")
                .arg("-in")
                .arg(path)
                .arg("-root")
                .arg(hex::encode(pin.root)),
            4096,
        )?;
        let counts = check_result(&raw, &pin, self.snapshot.count)?;
        Ok(
            serde_json::json!({"counts": counts, "quorum": pin.quorum, "terminal_root":hex::encode(pin.root)}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_verifier_response_is_exact_and_bounded() {
        let pin = TerminalPin {
            root: [0; 48],
            quorum: "12".into(),
        };
        let ok = serde_json::json!({"terminal_openings":"verified","terminal_root":hex::encode(pin.root),
            "ballots":3,"counts":[1,1,1],"quorum":"12","cast_proofs_verified":false,"shuffle_proofs_verified":false});
        assert_eq!(
            check_result(ok.to_string().as_bytes(), &pin, 3).unwrap(),
            [1, 1, 1]
        );
        for (k, v) in [
            ("unexpected", serde_json::json!(true)),
            ("counts", serde_json::json!([2, 3, 4])),
            ("ballots", serde_json::json!(true)),
            ("quorum", serde_json::json!("13")),
            ("terminal_root", serde_json::json!("00")),
            ("shuffle_proofs_verified", serde_json::json!(true)),
        ] {
            let mut bad = ok.clone();
            bad[k] = v;
            assert!(check_result(bad.to_string().as_bytes(), &pin, 3).is_err());
        }
    }
}
