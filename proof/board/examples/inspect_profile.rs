//! Generate public, reproducible synthetic boards and measure only an external Rust observer.
use anyhow::{ensure, Context, Result};
use clap::Parser;
use pqmix_kem::SyntheticTransport;
use pqmix_relation::{board_width, tag_commitment, MAX_BALLOTS};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha384};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Parser)]
struct Args {
    #[arg(long, value_parser=clap::value_parser!(u32).range(1..=MAX_BALLOTS as i64))]
    count: u32,
    /// Public 32-byte hex seed. All fixture keys, ballots and permutations are reproducible.
    #[arg(long)]
    seed: String,
    #[arg(long)]
    observer: PathBuf,
    #[arg(long)]
    meter: PathBuf,
    #[arg(long)]
    scratch: PathBuf,
    /// A new JSON result file. Synthetic boards are removed after the scan.
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    host_context: Option<String>,
}

// Used only by this public benchmark. This stream must never supply a private election.
struct PublicBytes {
    seed: [u8; 32],
    count: u32,
    counter: u64,
    block: [u8; 48],
    offset: usize,
}

impl Read for PublicBytes {
    fn read(&mut self, mut out: &mut [u8]) -> io::Result<usize> {
        let len = out.len();
        while !out.is_empty() {
            if self.offset == self.block.len() {
                let mut h = Sha384::new();
                h.update(b"pqmix/research/inspect-fixture/v1");
                h.update(self.seed);
                h.update(self.count.to_be_bytes());
                h.update(self.counter.to_be_bytes());
                self.block = h.finalize().into();
                self.counter = self
                    .counter
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("test stream exhausted"))?;
                self.offset = 0;
            }
            let amount = out.len().min(self.block.len() - self.offset);
            out[..amount].copy_from_slice(&self.block[self.offset..self.offset + amount]);
            self.offset += amount;
            out = &mut out[amount..];
        }
        Ok(len)
    }
}

fn write_fixture(dir: &Path, count: u32, seed: [u8; 32]) -> Result<u64> {
    let mut rng = PublicBytes {
        seed,
        count,
        counter: 0,
        block: [0; 48],
        offset: 48,
    };
    let transport = SyntheticTransport::new(&mut rng)?;
    fs::write(dir.join("session.bin"), transport.session)?;
    fs::write(dir.join("keys.bin"), transport.public_keys.concat())?;
    let mut tags = File::create_new(dir.join("tag-commitments.bin"))?;
    for stage in 0..3 {
        let (mut key, mut blind) = ([0; 32], [0; 32]);
        rng.read_exact(&mut key)?;
        rng.read_exact(&mut blind)?;
        tags.write_all(&tag_commitment(&transport.session, stage, &key, &blind))?;
    }
    let mut ids = BufWriter::new(File::create_new(dir.join("credentials.bin"))?);
    for i in 0..count {
        let mut id = [0; 32];
        id[28..].copy_from_slice(&i.to_be_bytes());
        ids.write_all(&id)?;
    }
    ids.flush()?;
    let file = |b| dir.join(format!("board-{b}.bin"));
    transport.write_cast(count, File::create_new(file(0))?, &mut rng)?;
    for s in 0..3 {
        transport.mix(
            count,
            s,
            &File::open(file(s))?,
            File::create_new(file(s + 1))?,
            &mut rng,
        )?;
    }
    let mut total = 0;
    for b in 0..4 {
        let length = fs::metadata(file(b))?.len();
        let width = board_width(b as u8).map_err(anyhow::Error::msg)?;
        ensure!(
            length == u64::from(count) * width as u64,
            "wrong synthetic board width"
        );
        total += length;
    }
    Ok(total)
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn file_hash(path: &Path) -> Result<String> {
    let mut hash = Sha256::new();
    io::copy(&mut File::open(path)?, &mut hash)?;
    Ok(hex::encode(hash.finalize()))
}

fn swap() -> Option<String> {
    #[cfg(target_os = "macos")]
    if let Ok(result) = Command::new("/usr/sbin/sysctl")
        .args(["-n", "vm.swapusage"])
        .output()
    {
        if result.status.success() {
            return Some(String::from_utf8_lossy(&result.stdout).trim().to_owned());
        }
    }
    None
}

#[cfg(unix)]
fn free_bytes(path: &Path) -> Result<u64> {
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    let name = CString::new(path.as_os_str().as_bytes())?;
    let mut stats = MaybeUninit::<libc::statvfs>::uninit();
    // statvfs initializes stats only after a successful call with this valid C string.
    if unsafe { libc::statvfs(name.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let info = unsafe { stats.assume_init() };
    Ok((info.f_bavail as u64).saturating_mul(info.f_frsize as u64))
}

fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(!args.output.exists(), "output already exists");
    let mut seed = [0; 32];
    hex::decode_to_slice(&args.seed, &mut seed)?;
    ensure!(
        args.observer.is_absolute() && args.meter.is_absolute(),
        "supply absolute trusted tool paths"
    );
    let observer = args.observer.canonicalize()?;
    let meter = args.meter.canonicalize()?;
    let generator = std::env::current_exe()?.canonicalize()?;
    let generator_id = file_hash(&generator)?;
    let observer_id = file_hash(&observer)?;
    let meter_id = file_hash(&meter)?;
    let scratch = tempfile::Builder::new()
        .prefix("rust-pqmix-inspect-")
        .tempdir_in(&args.scratch)?;
    let public = scratch.path().join("public");
    fs::create_dir(&public)?;
    let needed = u64::from(args.count) * (30_312 + 32) + 9584;
    #[cfg(unix)]
    ensure!(
        free_bytes(scratch.path())? >= needed + 2 * 1024 * 1024 * 1024,
        "require two GiB free beyond the temporary public fixture"
    );
    let setup_begin = Instant::now();
    let before_generation = swap();
    let bytes = write_fixture(&public, args.count, seed)?;
    ensure!(
        bytes == u64::from(args.count) * 30_312,
        "unexpected total fixture width"
    );
    let setup_seconds = setup_begin.elapsed().as_secs_f64();
    let start = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let before_scan = swap();
    let resource_file = scratch.path().join("wait4.json");
    let mut child = Command::new(&meter)
        .args(["measure", "--rss-limit-mib", "1024"])
        .arg(&resource_file)
        .arg(&observer)
        .args(["--cast-profile", "risc0", "inspect"])
        .arg(&public)
        .arg("--count")
        .arg(args.count.to_string())
        .args(["--phase", "chain"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut output = Vec::new();
    let read = child
        .stdout
        .take()
        .context("missing meter stdout")?
        .take(32_769)
        .read_to_end(&mut output);
    if read.is_err() || output.len() > 32_768 {
        let _ = child.kill();
        let _ = child.wait();
        read?;
        anyhow::bail!("meter output exceeded the profile limit");
    }
    ensure!(child.wait()?.success(), "meter or scanner failed");
    let after_scan = swap();
    let first = std::str::from_utf8(&output)?
        .lines()
        .next()
        .context("scanner output missing")?;
    let pins: Value = serde_json::from_str(first)?;
    let obj = pins.as_object().context("expected candidate pin object")?;
    ensure!(
        obj.len() == 6
            && ["casts", "chain", "roster", "stage0", "stage1", "stage2"]
                .iter()
                .all(|key| obj
                    .get(*key)
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.len() == 96 && hex::decode(s).is_ok())),
        "invalid candidate pins"
    );
    let mut raw_resources = Vec::new();
    File::open(resource_file)?
        .take(16_385)
        .read_to_end(&mut raw_resources)?;
    ensure!(
        raw_resources.len() <= 16_384,
        "unexpected resource report size"
    );
    let mut resources: Value = serde_json::from_slice(&raw_resources)?;
    ensure!(
        resources["exit"] == 0 && resources["stopped_for_memory"] == false,
        "failed resource measurement"
    );
    let exact_argv = resources
        .as_object_mut()
        .context("meter report")?
        .remove("command")
        .context("meter argv")?;
    let argv_sha = sha(&serde_json::to_vec(&exact_argv)?);
    ensure!(
        file_hash(&observer)? == observer_id
            && file_hash(&meter)? == meter_id
            && file_hash(&generator)? == generator_id,
        "tool changed during measurement"
    );
    let report = json!({
        "protocol":"Rust synthetic ML-KEM-1024 four-list structural inspection only","count":args.count,
        "seed_hex":hex::encode(seed),"seed_derivation":"SHA-384(domain || seed || count_be32 || counter_be64), counter from zero",
        "fixture_ciphertext_bytes":bytes,"fixture_total_bytes":needed,"fixture_retained":false,
        "fixture_generation_seconds_excluded":setup_seconds,"host_context_operator_reported":args.host_context,
        "scan_start_unix_seconds":start,"swap_before_generation":before_generation,"swap_before_scan":before_scan,"swap_after_scan":after_scan,
        "file_cache":"unflushed after generation","process_measurement":resources,
        "scan_command_template":["pqmix-board","--cast-profile","risc0","inspect","$PUBLIC_FIXTURE","--count",args.count.to_string(),"--phase","chain"],
        "executed_argv_sha256":argv_sha,"argv_hash_encoding":"UTF-8 compact JSON array before public path substitution",
        "observed_candidate_pins":pins,"external_pins_supplied":false,"verified_receipts":0,
        "observer_binary_sha256":observer_id,"meter_binary_sha256":meter_id,
        "fixture_generator_binary_sha256":generator_id,
        "binary_fingerprint_checks":"observer, fixture generator and meter checked both before fixture generation and after scan",
        "source_sha256":{
            "proof/board/examples/inspect_profile.rs":sha(include_bytes!("inspect_profile.rs")),
            "proof/board/src/board.rs":sha(include_bytes!("../src/board.rs")),
            "proof/board/src/main.rs":sha(include_bytes!("../src/main.rs")),
            "proof/board/src/verify.rs":sha(include_bytes!("../src/verify.rs")),
            "proof/board/Cargo.lock":sha(include_bytes!("../Cargo.lock")),
            "kem/src/transport.rs":sha(include_bytes!("../../../kem/src/transport.rs")),
            "kem/src/terminal.rs":sha(include_bytes!("../../../kem/src/terminal.rs")),
            "proof/relation/src/lib.rs":sha(include_bytes!("../../relation/src/lib.rs")),
            "proof/relation/src/envelope.rs":sha(include_bytes!("../../relation/src/envelope.rs"))
        }
    });
    let parent = args
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut out = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(&mut out, &report)?;
    writeln!(out)?;
    out.persist_noclobber(&args.output)?;
    println!(
        "count={} wall={} resident_bytes={}",
        args.count,
        report["process_measurement"]["wall_seconds"],
        report["process_measurement"]["wait4_maxrss_bytes"]
    );
    Ok(())
}
