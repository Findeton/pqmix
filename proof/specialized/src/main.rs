//! One-thread public verification and private proving for the specialized profile.
use anyhow::{anyhow, bail, ensure, Context, Result};
use pqmix_relation::{cast_journal, hash, roster_digest, Hash, CAST_WIDTH, KEY_BYTES, MAX_BALLOTS};
use batch_io::election_argument as argument;
use pqmix_specialized::{
    cast::{build_cast, CastRoster, CastStatement, CastWitness, RegisteredSlots, JOURNAL_BYTES},
    cast_circuit_id, Circuit, STRICT_REPETITIONS,
};
use serde_json::{json, Value};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    time::Instant,
};
#[path = "bin_helpers/batch.rs"]
mod batch_cli;
mod batch_io;

pub(crate) fn open_regular(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    ensure!(f.metadata()?.is_file(), "expected a regular file");
    Ok(f)
}

fn exact(path: &Path, len: usize) -> Result<Vec<u8>> {
    let f = open_regular(path)?;
    ensure!(
        f.metadata()?.len() == len as u64,
        "wrong public file length"
    );
    let mut v = Vec::with_capacity(len);
    f.take(len as u64 + 1).read_to_end(&mut v)?;
    ensure!(v.len() == len, "public file changed length");
    Ok(v)
}
fn pin(s: &str) -> Result<Hash> {
    let mut out = [0; 48];
    hex::decode_to_slice(s, &mut out).context("expected 96 hexadecimal pin characters")?;
    Ok(out)
}
fn count(s: &str) -> Result<u32> {
    let n: u32 = s.parse()?;
    ensure!(
        (1..=MAX_BALLOTS).contains(&n),
        "unsupported number of fixed slots"
    );
    Ok(n)
}
fn e(s: &'static str) -> anyhow::Error {
    anyhow!(s)
}
struct Setup {
    session: [u8; 32],
    keys: [Vec<u8>; 6],
    commits: [Hash; 3],
    ordered: Vec<[u8; 32]>,
    roster: Hash,
    slots: Hash,
}
impl Setup {
    fn read(public: &Path, n: u32) -> Result<Self> {
        let session = exact(&public.join("session.bin"), 32)?.try_into().unwrap();
        let keys_flat = exact(&public.join("keys.bin"), 6 * KEY_BYTES)?;
        let keys: [Vec<u8>; 6] =
            std::array::from_fn(|i| keys_flat[i * KEY_BYTES..(i + 1) * KEY_BYTES].to_vec());
        let ids = std::array::from_fn(|i| hash(&[&keys[i]]));
        let tags = exact(&public.join("tag-commitments.bin"), 144)?;
        let commits = std::array::from_fn(|i| tags[48 * i..48 * (i + 1)].try_into().unwrap());
        let roster = roster_digest(&session, &ids, &commits);
        let creds = exact(&public.join("credentials.bin"), n as usize * 32)?;
        let slots = hash(&[
            b"pqmix/board/v1/credentials",
            &session,
            &n.to_be_bytes(),
            &creds,
        ]);
        let ordered = creds
            .chunks_exact(32)
            .map(|v| v.try_into().unwrap())
            .collect();
        Ok(Self {
            session,
            keys,
            commits,
            ordered,
            roster,
            slots,
        })
    }
    fn authenticate(&self, roster: &Hash, slots: &Hash) -> Result<(CastRoster, RegisteredSlots)> {
        let key_data = CastRoster::authenticate(&self.session, &self.keys, &self.commits, roster)
            .map_err(e)?;
        let slot_data =
            RegisteredSlots::authenticate(&self.session, &self.ordered, slots).map_err(e)?;
        Ok((key_data, slot_data))
    }
}
struct OsRandom;
impl Read for OsRandom {
    fn read(&mut self, dest: &mut [u8]) -> io::Result<usize> {
        getrandom::getrandom(dest).map_err(|err| io::Error::other(err.to_string()))?;
        Ok(dest.len())
    }
}
fn input_choice() -> Result<u8> {
    let mut b = Vec::new();
    io::stdin().lock().take(4).read_to_end(&mut b)?;
    if b.last() == Some(&b'\n') {
        b.pop();
    }
    ensure!(
        b.len() == 1 && (b'1'..=b'3').contains(&b[0]),
        "expected one private choice, 1 through 3, on stdin"
    );
    Ok(b[0] - b'0')
}
fn private_file(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?)
}
fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = private_file(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}
fn publish<T>(out: &Path, work: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(out)
        .context("new output directory required")?;
    let run = (|| {
        let tmp = tempfile::Builder::new()
            .prefix(".private-")
            .tempdir_in(out)?;
        let value = work(tmp.path())?;
        File::open(tmp.path())?.sync_all()?;
        fs::rename(tmp.path(), out.join("public"))?;
        File::open(out)?.sync_all()?;
        Ok(value)
    })();
    if run.is_err() {
        let _ = fs::remove_dir(out);
    }
    run
}
fn summary(s: argument::Stats) -> Value {
    json!({"repetitions":s.repetitions,"private_inputs":s.inputs,"ands":s.ands,"xors":s.xors,
           "nots":s.nots,"proof_bytes":s.proof_bytes})
}
fn help() {
    println!(
        "pqmix-specialized pins PUBLIC COUNT
pqmix-specialized size PUBLIC COUNT ROSTER SLOTS SLOT
pqmix-specialized cast PUBLIC COUNT ROSTER SLOTS SLOT NEW_DIRECTORY  (private choice on stdin)
pqmix-specialized verify-cast PUBLIC COUNT ROSTER SLOTS SLOT DIRECTORY
pqmix-specialized trial-cast R PUBLIC COUNT ROSTER SLOTS SLOT NEW_DIRECTORY
pqmix-specialized trial-verify-cast R PUBLIC COUNT ROSTER SLOTS SLOT DIRECTORY
pqmix-specialized batch --help
The strict cast verifier uses 512 repetitions. Trial proofs are research measurements."
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CastMode {
    Size,
    Prove,
    Verify,
}

fn cast_command(args: &[String], started: Instant) -> Result<Value> {
    let command = args.first().context("missing cast command")?.as_str();
    let mode = match command {
        "size" => CastMode::Size,
        "cast" | "trial-cast" => CastMode::Prove,
        "verify-cast" | "trial-verify-cast" => CastMode::Verify,
        _ => bail!("unknown command, use --help"),
    };
    let mut rest = &args[1..];
    let trial = matches!(command, "trial-cast" | "trial-verify-cast");
    let repetitions = if trial {
        let value: u16 = rest
            .first()
            .context("trial repetition count required")?
            .parse()?;
        ensure!(
            (1..STRICT_REPETITIONS).contains(&value),
            "trial repetitions must be between 1 and 511"
        );
        rest = &rest[1..];
        value
    } else {
        STRICT_REPETITIONS
    };
    let expected_args = if mode == CastMode::Size { 5 } else { 6 };
    ensure!(
        rest.len() == expected_args,
        "incorrect arguments, use --help"
    );
    let n = count(&rest[1])?;
    let roster_pin = pin(&rest[2])?;
    let slots_pin = pin(&rest[3])?;
    let slot: u32 = rest[4].parse()?;
    ensure!(slot < n, "slot outside registered electorate");
    let cache_start = Instant::now();
    let setup = Setup::read(Path::new(&rest[0]), n)?;
    let (roster, slots) = setup.authenticate(&roster_pin, &slots_pin)?;
    let cache_seconds = cache_start.elapsed().as_secs_f64();
    let credential = &setup.ordered[slot as usize];
    let circuit_id = cast_circuit_id();
    let mut result = json!({
        "operation": command, "threads": 1, "count": n, "slot": slot,
        "circuit": hex::encode(circuit_id), "roster": hex::encode(roster_pin), "slots": hex::encode(slots_pin),
        "wire_bytes": CAST_WIDTH, "journal_bytes": JOURNAL_BYTES, "cache_seconds": cache_seconds,
    });
    if mode == CastMode::Verify {
        let public = Path::new(&rest[5]).join("public");
        let wire = exact(&public.join("row.bin"), CAST_WIDTH)?;
        let journal = exact(&public.join("cast.journal"), JOURNAL_BYTES)?;
        let statement =
            CastStatement::from_board(&roster, slot, credential, &wire, &journal).map_err(e)?;
        let digest = statement
            .registered_digest(&circuit_id, &slots)
            .map_err(e)?;
        let proof_file = open_regular(&public.join("cast.proof"))?;
        let declared_bytes = proof_file.metadata()?.len();
        let dummy = CastWitness::dummy();
        let verify_start = Instant::now();
        let stats = argument::verify(&proof_file, &digest, repetitions, |c| {
            Ok(build_cast(c, &statement, &dummy).accept)
        })?;
        let verify_seconds = verify_start.elapsed().as_secs_f64();
        ensure!(
            stats.proof_bytes == declared_bytes && proof_file.metadata()?.len() == declared_bytes,
            "incorrect public proof length"
        );
        result["statement"] = json!(hex::encode(digest));
        result["proof_bytes"] = json!(stats.proof_bytes);
        result["gates"] = summary(stats);
        result["repetitions"] = json!(repetitions);
        result["profile"] = json!(if trial { "trial" } else { "strict" });
        result["verification_seconds"] = json!(verify_seconds);
        result["proof_verified"] = json!(!trial);
        result["strict_verification"] = json!(!trial);
        result["trial_proof_verified"] = json!(trial);
    } else {
        let choice = if mode == CastMode::Size {
            1
        } else {
            input_choice()?
        };
        let encryption_start = Instant::now();
        let witness = CastWitness::sample(choice, &mut OsRandom)?;
        let wire = witness.form_wire(&setup.session, &setup.keys).map_err(e)?;
        ensure!(wire.len() == CAST_WIDTH, "native cast wire width differs");
        let journal = cast_journal(
            &setup.session,
            &setup.roster,
            slot,
            credential,
            &hash(&[&wire]),
        );
        let statement =
            CastStatement::from_board(&roster, slot, credential, &wire, &journal).map_err(e)?;
        let digest = statement
            .registered_digest(&circuit_id, &slots)
            .map_err(e)?;
        result["statement"] = json!(hex::encode(digest));
        result["native_encryption_seconds"] = json!(encryption_start.elapsed().as_secs_f64());
        if mode == CastMode::Size {
            let clear_start = Instant::now();
            let mut circuit = Circuit::new();
            let output = build_cast(&mut circuit, &statement, &witness);
            ensure!(
                circuit.observe(output.accept) && output.wire.len() == wire.len(),
                "cast circuit rejected native witness"
            );
            ensure!(
                output
                    .wire
                    .iter()
                    .zip(&wire)
                    .all(|(&b, &expected)| circuit.reveal_byte(b) == expected),
                "clear evaluation differs from native cast"
            );
            let shape = circuit.counts();
            result["clear_seconds"] = json!(clear_start.elapsed().as_secs_f64());
            result["gates"] = json!(shape);
            let mut sizes = serde_json::Map::new();
            for r in [1, 8, 64, 219, 438, STRICT_REPETITIONS] {
                sizes.insert(
                    r.to_string(),
                    json!(argument::proof_bytes(r, shape.inputs, shape.ands)?),
                );
            }
            result["derived_proof_bytes_by_repetitions"] = Value::Object(sizes);
            result["all_wire_bytes_match"] = json!(true);
            result["proof_verified"] = json!(false);
        } else {
            let output = Path::new(&rest[5]);
            let (stats, proving_seconds) = publish(output, |public| {
                write_new(&public.join("row.bin"), &wire)?;
                write_new(&public.join("cast.journal"), &journal)?;
                let mut proof_file = private_file(&public.join("cast.proof"))?;
                let proving_start = Instant::now();
                let stats = argument::prove(&mut proof_file, &digest, repetitions, |c| {
                    Ok(build_cast(c, &statement, &witness).accept)
                })?;
                let prove_time = proving_start.elapsed().as_secs_f64();
                ensure!(
                    proof_file.metadata()?.len() == stats.proof_bytes,
                    "generated proof length differs from circuit encoding"
                );
                proof_file.sync_all()?;
                Ok((stats, prove_time))
            })?;
            result["repetitions"] = json!(repetitions);
            result["profile"] = json!(if trial { "trial" } else { "strict" });
            result["proof_bytes"] = json!(stats.proof_bytes);
            result["gates"] = summary(stats);
            result["proving_seconds"] = json!(proving_seconds);
            result["proof_verified"] = json!(false);
        }
    }
    result["total_seconds"] = json!(started.elapsed().as_secs_f64());
    Ok(result)
}

fn run() -> Result<()> {
    let started = Instant::now();
    let args: Vec<_> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("--help" | "-h" | "help") => {
            help();
            Ok(())
        }
        Some("batch") => batch_cli::run(&args[1..]),
        Some("pins") => {
            ensure!(args.len() == 3, "pins PUBLIC COUNT");
            let n = count(&args[2])?;
            let setup = Setup::read(Path::new(&args[1]), n)?;
            setup.authenticate(&setup.roster, &setup.slots)?;
            println!(
                "{}",
                json!({"operation":"candidate_registration_pins", "count":n,
                "roster":hex::encode(setup.roster), "slots":hex::encode(setup.slots),
                "independently_authenticated":false})
            );
            Ok(())
        }
        _ => {
            println!("{}", cast_command(&args, started)?);
            Ok(())
        }
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("pqmix-specialized: {err:#}");
        std::process::exit(1);
    }
}
