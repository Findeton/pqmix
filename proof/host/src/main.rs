use anyhow::{bail, ensure, Context, Result};
use hex::FromHex;
use risc0_binfmt::ProgramBinary;
use risc0_zkvm::{
    compute_image_id, sha::Digest, Executor, ExecutorEnv, ExternalProver, InnerReceipt, Prover,
    ProverOpts, Receipt, VerifierContext,
};
use serde::Deserialize;
use std::{
    env,
    fs::File,
    io::{Cursor, Read, Write},
    path::Path,
    time::Instant,
};
use tempfile::NamedTempFile;

const MAX_WITNESS: usize = 64 * 1024;
const MAX_JOURNAL: usize = 1024;
const MAX_RECEIPT: usize = 256 * 1024 * 1024;
const MAX_IMAGE: usize = 4 * 1024 * 1024;
const SEGMENT_PO2: u32 = 18;

fn image_id() -> Result<Digest> {
    Ok(Digest::from_hex(include_str!("../../image-id.hex").trim())?)
}

fn read_bounded(path: &str, limit: usize) -> Result<Vec<u8>> {
    let file = File::open(path).with_context(|| format!("open {path}"))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit as u64,
        "unexpected file type or size"
    );
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "file exceeds limit");
    Ok(bytes)
}

fn publish_new(path: &str, bytes: &[u8]) -> Result<()> {
    let target = Path::new(path);
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.flush()?;
    temp.persist_noclobber(target)?;
    Ok(())
}

fn verify(receipt: &Receipt, expected: &[u8]) -> Result<()> {
    verify_for_image(receipt, expected, image_id()?)
}

fn verify_for_image(receipt: &Receipt, expected: &[u8], expected_image: Digest) -> Result<()> {
    let InnerReceipt::Composite(inner) = &receipt.inner else {
        bail!("a direct composite STARK receipt is required")
    };
    ensure!(
        !inner.segments.is_empty() && inner.assumption_receipts.is_empty(),
        "unexpected empty or composed receipt"
    );
    ensure!(
        inner
            .segments
            .iter()
            .all(|segment| segment.hashfn == "poseidon2" && !segment.seal.is_empty()),
        "unexpected segment proof format"
    );
    ensure!(receipt.journal.bytes == expected, "journal mismatch");
    receipt.verify_with_context(
        &VerifierContext::default().with_dev_mode(false),
        expected_image,
    )?;
    Ok(())
}

fn verify_file(expected: &str, proof: &str) -> Result<()> {
    let journal = read_bounded(expected, MAX_JOURNAL)?;
    let bytes = read_bounded(proof, MAX_RECEIPT)?;
    let receipt = decode_receipt(&bytes)?;
    verify(&receipt, &journal)
}

fn decode_receipt(bytes: &[u8]) -> Result<Receipt> {
    let mut cursor = Cursor::new(bytes);
    let mut decoder = rmp_serde::Deserializer::new(&mut cursor);
    decoder.set_max_depth(48);
    let receipt = Receipt::deserialize(&mut decoder)?;
    ensure!(
        cursor.position() == bytes.len() as u64,
        "trailing receipt bytes"
    );
    Ok(receipt)
}

fn run(guest: &str, private: &str, public: &str, out: Option<&str>) -> Result<()> {
    // The local prover receives the entire witness. Its path is a trusted
    // operator setting, never an input obtained from a public board.
    let server =
        env::var_os("PQMIX_R0VM").context("set PQMIX_R0VM to the trusted absolute r0vm path")?;
    let server = Path::new(&server);
    ensure!(
        server.is_absolute() && server.is_file(),
        "PQMIX_R0VM must be an absolute path to a trusted local executable"
    );
    let server = server.canonicalize()?;
    let elf = read_bounded(guest, MAX_IMAGE)?;
    ensure!(
        compute_image_id(&elf)? == image_id()?,
        "unexpected guest image"
    );
    let witness = read_bounded(private, MAX_WITNESS)?;
    let expected = read_bounded(public, MAX_JOURNAL)?;
    let mut builder = ExecutorEnv::builder();
    builder
        .segment_limit_po2(SEGMENT_PO2)
        .write_slice(&(witness.len() as u32).to_le_bytes())
        .write_slice(&witness);
    let exec = builder.build()?;
    let prover = ExternalProver::new("local-r0vm", server);
    let start = Instant::now();
    if let Some(out) = out {
        let opts = ProverOpts::composite().with_dev_mode(false);
        let info = prover.prove_with_ctx(
            exec,
            &VerifierContext::default().with_dev_mode(false),
            &elf,
            &opts,
        )?;
        let prove_seconds = start.elapsed().as_secs_f64();
        verify(&info.receipt, &expected)?;
        let wire = rmp_serde::to_vec(&info.receipt)?;
        ensure!(wire.len() <= MAX_RECEIPT, "receipt exceeds profile limit");
        publish_new(out, &wire)?;
        println!("verified=true receipt=composite segments={} total_cycles={} user_cycles={} proof_bytes={} prove_seconds={prove_seconds:.3}",
            info.stats.segments, info.stats.total_cycles, info.stats.user_cycles, wire.len());
    } else {
        let session = prover.execute(exec, &elf)?;
        ensure!(
            session.exit_code == risc0_zkvm::ExitCode::Halted(0),
            "guest did not halt successfully"
        );
        ensure!(
            session.journal.bytes == expected,
            "execution journal mismatch"
        );
        println!(
            "execution_only=true segments={} user_cycles={} elapsed_seconds={:.3}",
            session.segments.len(),
            session.cycles(),
            start.elapsed().as_secs_f64()
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    ensure!(
        env::var_os("RISC0_DEV_MODE").is_none(),
        "unset RISC0_DEV_MODE; this profile requires real receipts"
    );
    let args: Vec<_> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["pack", user_elf, combined] => {
            let user = read_bounded(user_elf, MAX_IMAGE)?;
            let binary = ProgramBinary::new(&user, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
            let id = compute_image_id(&binary)?;
            publish_new(combined, &binary)?;
            println!("{id}");
            Ok(())
        }
        ["verify", expected, proof] => {
            verify_file(expected, proof)?;
            println!("proof_verification=pass");
            Ok(())
        }
        ["prove", guest, private, expected, output] => run(guest, private, expected, Some(output)),
        ["execute", guest, private, expected] => run(guest, private, expected, None),
        _ => bail!("usage: pqmix-proof pack USER_ELF COMBINED | execute GUEST WITNESS EXPECTED | prove GUEST WITNESS EXPECTED RECEIPT | verify EXPECTED RECEIPT"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use risc0_zkvm::{FakeReceipt, Groth16Receipt, MaybePruned, ReceiptClaim};

    #[test]
    fn rejects_unsupported_receipt_types_before_verification() {
        let claim = MaybePruned::<ReceiptClaim>::Pruned(Digest::ZERO);
        let fake = InnerReceipt::Fake(FakeReceipt::new(claim.clone()));
        let groth16 = InnerReceipt::Groth16(Groth16Receipt::new(vec![], claim, Digest::ZERO));
        for inner in [fake, groth16] {
            let receipt = Receipt::new(inner, vec![]);
            let error = verify(&receipt, &[]).unwrap_err();
            assert!(error.to_string().contains("direct composite STARK"));
        }
    }

    #[test]
    #[ignore = "requires the genuine receipt and independent journal from a synthetic proving run"]
    fn genuine_receipt_rejects_wrong_trusted_image() -> Result<()> {
        let wire = read_bounded(&env::var("PQMIX_TEST_RECEIPT")?, MAX_RECEIPT)?;
        let expected = read_bounded(&env::var("PQMIX_TEST_JOURNAL")?, MAX_JOURNAL)?;
        let mut receipt = decode_receipt(&wire)?;
        verify(&receipt, &expected)?;
        ensure!(image_id()? != Digest::ZERO, "invalid positive test image");
        ensure!(
            verify_for_image(&receipt, &expected, Digest::ZERO).is_err(),
            "wrong image accepted"
        );
        // Change a word in the first composite segment seal, keeping all trusted
        // inputs and all non-seal receipt fields unchanged.
        if let InnerReceipt::Composite(composite) = &mut receipt.inner {
            composite.segments[0].seal[0] ^= 1;
        }
        ensure!(
            verify(&receipt, &expected).is_err(),
            "changed segment seal accepted"
        );
        Ok(())
    }
}
