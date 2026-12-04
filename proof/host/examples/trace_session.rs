//! Trace a publicly reproducible synthetic witness. User-cycle counters depend on the witness.
//! Use this only with public regression inputs. Publishing counters for private witnesses can
//! disclose information about the secret computation.
use anyhow::{ensure, Context, Result};
use hex::FromHex;
use risc0_zkvm::{compute_image_id, sha::Digest, Executor, ExecutorEnv, ExitCode, ExternalProver};
use std::{env, ffi::OsStr, fs::File, io::Read, path::Path};

fn read_bounded(path: &OsStr, max: u64) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    ensure!(file.metadata()?.is_file(), "expected a regular file");
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= max, "input exceeds the profile limit");
    Ok(bytes)
}

fn main() -> Result<()> {
    ensure!(
        env::var_os("RISC0_DEV_MODE").is_none(),
        "unset RISC0_DEV_MODE"
    );
    let args: Vec<_> = env::args_os().skip(1).collect();
    ensure!(
        args.len() == 3,
        "usage: trace_session GUEST WITNESS EXPECTED_JOURNAL"
    );
    let server =
        env::var_os("PQMIX_R0VM").context("set PQMIX_R0VM to the trusted absolute r0vm path")?;
    let server = Path::new(&server);
    ensure!(
        server.is_absolute() && server.is_file(),
        "invalid r0vm path"
    );
    let guest = read_bounded(&args[0], 4 << 20)?;
    let expected_image = Digest::from_hex(include_str!("../../image-id.hex").trim())?;
    ensure!(
        compute_image_id(&guest)? == expected_image,
        "wrong guest image"
    );
    let witness = read_bounded(&args[1], 64 << 10)?;
    let expected = read_bounded(&args[2], 1024)?;
    let mut env = ExecutorEnv::builder();
    env.segment_limit_po2(18)
        .write_slice(&(witness.len() as u32).to_le_bytes())
        .write_slice(&witness);
    let session =
        ExternalProver::new("local-r0vm", server.canonicalize()?).execute(env.build()?, &guest)?;
    ensure!(
        session.exit_code == ExitCode::Halted(0),
        "guest did not halt successfully"
    );
    ensure!(
        session.journal.bytes == expected,
        "expected public journal mismatch"
    );
    let po2: Vec<_> = session.segments.iter().map(|s| s.po2).collect();
    let user: Vec<_> = session.segments.iter().map(|s| s.cycles).collect();
    println!("PQMIX_TRACE {{\"session_user_cycles\":{},\"segment_po2\":{:?},\"segment_user_cycles\":{:?}}}",
             session.cycles(), po2, user);
    Ok(())
}
