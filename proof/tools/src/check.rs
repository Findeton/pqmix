use anyhow::{ensure, Context, Result};
use std::{
    fs::{self, File},
    io::Read,
    path::Path,
    process::Command,
};

const EXPECTED_ACK: &[u8] = b"proof_verification=pass\n";

fn check(
    host: &Path,
    journal: &Path,
    receipt: &Path,
    label: &str,
    good: bool,
    development: bool,
) -> Result<()> {
    let mut cmd = Command::new(host);
    cmd.arg("verify")
        .arg(journal)
        .arg(receipt)
        .env_remove("RISC0_DEV_MODE");
    if development {
        cmd.env("RISC0_DEV_MODE", "1");
    }
    let output = cmd.output().with_context(|| format!("run {label}"))?;
    if good {
        ensure!(
            output.status.success() && output.stdout == EXPECTED_ACK,
            "{label}: valid receipt failed"
        );
    } else {
        ensure!(
            !output.status.success(),
            "{label}: verifier accepted an invalid case"
        );
    }
    println!("{label}=pass");
    Ok(())
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= limit,
        "unexpected file type or length"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "file exceeds limit");
    Ok(bytes)
}

pub fn run(host: &str, expected: &str, proof: &str) -> Result<()> {
    let host = Path::new(host).canonicalize()?;
    let journal = Path::new(expected);
    let receipt = Path::new(proof);
    let mut public = read_bounded(journal, 1024)?;
    let mut bytes = read_bounded(receipt, 256 * 1024 * 1024)?;
    ensure!(
        !public.is_empty() && bytes.len() >= 2,
        "expected a synthetic public journal and receipt"
    );
    check(&host, journal, receipt, "valid", true, false)?;
    check(
        &host,
        journal,
        receipt,
        "development_mode_rejected",
        false,
        true,
    )?;

    let temp = tempfile::tempdir()?;
    let changed_journal = temp.path().join("changed.journal");
    public[0] ^= 1;
    fs::write(&changed_journal, public)?;
    check(
        &host,
        &changed_journal,
        receipt,
        "wrong_journal_rejected",
        false,
        false,
    )?;
    let changed_receipt = temp.path().join("changed.receipt");
    // Truncation is a definite framing error, independently of randomized seal contents.
    fs::write(&changed_receipt, &bytes[..bytes.len() - 1])?;
    check(
        &host,
        journal,
        &changed_receipt,
        "truncated_receipt_rejected",
        false,
        false,
    )?;
    bytes.push(0);
    fs::write(&changed_receipt, bytes)?;
    check(
        &host,
        journal,
        &changed_receipt,
        "trailing_data_rejected",
        false,
        false,
    )
}
