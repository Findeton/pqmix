//! Reproduce the trace study using only the three specified public synthetic seeds.
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha384};
use std::{
    env,
    ffi::OsStr,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tempfile::{tempdir, tempfile, NamedTempFile};

const N: usize = 12;
const MAX_LOG: u64 = 1 << 20;
const HEADER: &str = "seed_index,public_seed_hex,ballot_count,role,stage,cast_slot,choice,input_index,output_index,journal_sha384,segments,user_cycles,padded_cycles,paging_cycles,reserved_cycles,segment_po2_rle,segment_padded_rows_rle,segment_user_cycles,receipt_status,receipt_bytes";

struct Tools {
    fixture: PathBuf,
    executor: PathBuf,
    r0vm: PathBuf,
    guest: PathBuf,
}
impl Tools {
    fn command(&self, exe: &Path, scratch: &Path) -> Command {
        let mut cmd = Command::new(exe);
        cmd.env_clear()
            .env("PATH", "/bin:/usr/bin")
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .env("TMPDIR", scratch)
            .env("RISC0_INFO", "1")
            .env("RUST_LOG", "info")
            .env("RAYON_NUM_THREADS", "1")
            .env("NO_COLOR", "1")
            .env("PQMIX_R0VM", &self.r0vm);
        cmd
    }
}

fn args() -> Result<(Tools, PathBuf)> {
    let mut pairs = std::collections::BTreeMap::new();
    let mut iter = env::args_os().skip(1);
    while let Some(k) = iter.next() {
        let path = PathBuf::from(iter.next().context("missing option value")?);
        ensure!(pairs.insert(k, path).is_none(), "duplicate option");
    }
    let output = pairs
        .remove(OsStr::new("--out"))
        .context("expected --out")?;
    let mut input = |flag: &str| -> Result<PathBuf> {
        let path = pairs
            .remove(OsStr::new(flag))
            .with_context(|| format!("expected {flag}"))?;
        let path = path.canonicalize()?;
        ensure!(path.is_file(), "expected a regular file for {flag}");
        Ok(path)
    };
    let tools = Tools {
        fixture: input("--fixture")?,
        executor: input("--executor")?,
        r0vm: input("--r0vm")?,
        guest: input("--guest")?,
    };
    ensure!(pairs.is_empty(), "unknown option");
    ensure!(
        env::var_os("RISC0_DEV_MODE").is_none(),
        "unset RISC0_DEV_MODE"
    );
    ensure!(!output.exists(), "choose a new CSV output");
    Ok((tools, output))
}

fn run_lengths(values: &[u64]) -> String {
    let mut spans = Vec::new();
    let mut start = 0;
    while start < values.len() {
        let value = values[start];
        let length = values[start..].iter().take_while(|v| **v == value).count();
        spans.push(format!("{value}*{length}"));
        start += length;
    }
    spans.join(" ")
}

fn single<T>(values: impl IntoIterator<Item = T>, name: &str) -> Result<T> {
    let mut values = values.into_iter();
    let first = values.next().with_context(|| format!("missing {name}"))?;
    ensure!(values.next().is_none(), "duplicate {name}");
    Ok(first)
}

fn counter(log: &str, kind: &str) -> Result<u64> {
    let words: Vec<_> = log.split_whitespace().collect();
    let value = single(
        words
            .windows(3)
            .filter(|w| w[1] == kind && w[2].trim_end_matches([',', '.']) == "cycles")
            .map(|w| w[0]),
        kind,
    )?;
    Ok(value.parse()?)
}

#[derive(Deserialize)]
struct Trace {
    segment_po2: Vec<u64>,
    segment_user_cycles: Vec<u64>,
    session_user_cycles: u64,
}

fn read_counters(log: &str) -> Result<String> {
    let marker = single(
        log.lines()
            .filter_map(|line| line.strip_prefix("PQMIX_TRACE ")),
        "SDK marker",
    )?;
    let trace: Trace = serde_json::from_str(marker)?;
    let n = trace.segment_po2.len();
    ensure!(
        n > 0 && n <= 1024 && n == trace.segment_user_cycles.len(),
        "invalid segment counts"
    );
    let declared: usize = single(
        log.lines()
            .filter_map(|l| l.split_once("number of segments: ").map(|(_, n)| n.trim())),
        "executor segment count",
    )?
    .parse()?;
    ensure!(declared == n, "inconsistent segment counts");
    let mut padded = Vec::with_capacity(n);
    for power in &trace.segment_po2 {
        ensure!(*power <= 31, "invalid trace exponent");
        padded.push(1u64 << power);
    }
    let user = counter(log, "user")?;
    let total = counter(log, "total")?;
    let paging = counter(log, "paging")?;
    let reserved = counter(log, "reserved")?;
    let sum = |v: &[u64]| {
        v.iter()
            .try_fold(0u64, |a, b| a.checked_add(*b))
            .context("cycle total overflow")
    };
    ensure!(
        sum(&trace.segment_user_cycles)? == user && trace.session_user_cycles == user,
        "inconsistent user cycles"
    );
    ensure!(
        sum(&padded)? == total && sum(&[user, paging, reserved])? == total,
        "inconsistent trace accounting"
    );
    let per_segment = trace
        .segment_user_cycles
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    Ok(format!(
        "{n},{user},{total},{paging},{reserved},{},{},{per_segment},not_proved,",
        run_lengths(&trace.segment_po2),
        run_lengths(&padded)
    ))
}

fn entry(
    tools: &Tools,
    scratch: &Path,
    election: &Path,
    stem: &str,
    prefix: &str,
    csv: &mut File,
) -> Result<()> {
    let journal = election.join("public").join(format!("{stem}.journal"));
    let witness = election.join("private").join(format!("{stem}.witness"));
    let mut exact = Vec::new();
    File::open(&journal)?.take(1025).read_to_end(&mut exact)?;
    ensure!(matches!(exact.len(), 173 | 290), "unexpected journal width");
    let mut log = tempfile()?;
    let status = tools
        .command(&tools.executor, scratch)
        .args([&tools.guest, &witness, &journal])
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log.try_clone()?))
        .status()?;
    ensure!(
        log.metadata()?.len() <= MAX_LOG,
        "trace log exceeded sample limit"
    );
    let mut message = String::new();
    log.seek(SeekFrom::Start(0))?;
    log.take(MAX_LOG + 1).read_to_string(&mut message)?;
    ensure!(status.success(), "public sample {stem} failed: {message}");
    let counts = read_counters(&message).with_context(|| format!("public sample {stem}"))?;
    writeln!(
        csv,
        "{prefix},{},{counts}",
        hex::encode(Sha384::digest(&exact))
    )?;
    Ok(())
}

fn election(tools: &Tools, scratch: &Path, seed_number: usize, csv: &mut File) -> Result<()> {
    let seed = Sha256::digest(format!("pqmix/trace-diagnostic/v1/seed/{seed_number}").as_bytes());
    let seed_file = scratch.join(format!("field-seed-{seed_number}"));
    fs::write(&seed_file, seed)?;
    let work = scratch.join(format!("election-{seed_number}"));
    let status = tools
        .command(&tools.fixture, scratch)
        .args(["board", "12"])
        .args([&work, &seed_file])
        .status()?;
    ensure!(status.success(), "public synthetic fixture failed");
    let common = format!("{seed_number},{},{N}", hex::encode(seed));
    for slot in 0..N {
        let prefix = format!("{common},cast,,{slot},{},,", 1 + slot % 3);
        entry(tools, scratch, &work, &format!("cast-{slot}"), &prefix, csv)?;
    }
    let mut order: Vec<usize> = (0..N).collect();
    for stage in 0..3 {
        let mut used = [false; N];
        let mut successor = Vec::with_capacity(N);
        for output in 0..N {
            let stem = format!("row-{stage}-{output}");
            let mut header = [0u8; 486];
            File::open(work.join("private").join(format!("{stem}.witness")))?
                .read_exact(&mut header)?;
            let index = |pos: usize| {
                u32::from_be_bytes([
                    header[pos],
                    header[pos + 1],
                    header[pos + 2],
                    header[pos + 3],
                ]) as usize
            };
            ensure!(
                &header[..9] == b"PQMXW01\0R"
                    && index(473) == N
                    && usize::from(header[477]) == stage
                    && index(482) == output,
                "incorrect synthetic row header"
            );
            let input = index(478);
            ensure!(
                input < N && !used[input],
                "synthetic stage is not a permutation"
            );
            used[input] = true;
            let cast = order[input];
            successor.push(cast);
            let prefix = format!(
                "{common},row,{stage},{cast},{},{input},{output}",
                1 + cast % 3
            );
            entry(tools, scratch, &work, &stem, &prefix, csv)?;
        }
        order = successor;
    }
    Ok(())
}

fn main() -> Result<()> {
    let (tools, output) = args()?;
    let scratch = tempdir()?;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = NamedTempFile::new_in(parent)?;
    writeln!(file, "{HEADER}")?;
    for seed in 0..3 {
        election(&tools, scratch.path(), seed, file.as_file_mut())?;
    }
    file.as_file_mut().sync_all()?;
    file.persist_noclobber(&output)?;
    println!("144 public synthetic executions matched their journals");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn run_lengths_preserve_order() {
        assert_eq!(run_lengths(&[18, 18, 17, 18]), "18*2 17*1 18*1");
    }
    #[test]
    fn repeated_cycle_counters_are_rejected() {
        assert_eq!(
            counter("trace: 13 user cycles, and 20 paging cycles", "user").unwrap(),
            13
        );
        assert!(counter("13 user cycles and 5 user cycles", "user").is_err());
    }
}
