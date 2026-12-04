//! Synthetic stand-alone budget diagnostics for the frozen batch proof.
mod fixture;
mod pressure;
mod storage;
mod frozen_route {
    include!(concat!(env!("OUT_DIR"), "/unchanged_route.rs"));
}
use anyhow::{anyhow, bail, ensure, Result};
use fixture::{checked, Boards};
use pqmix_batch_io::election_argument as argument;
use pqmix_relation as rel;
use pqmix_specialized::{
    batch, batch_circuit_id, batch_statement_digest, Circuit, STRICT_REPETITIONS,
};
use serde_json::{json, Value};
use std::{
    cell::Cell,
    env,
    fs::File,
    io::{self, BufReader, Read, Seek, Write},
    mem::MaybeUninit,
    path::Path,
    time::Instant,
};

fn cpu() -> Result<f64> {
    let mut usage = MaybeUninit::<libc::rusage>::uninit();
    // getrusage initializes the complete rusage on successful return.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let u = unsafe { usage.assume_init() };
    let seconds = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    Ok(seconds(u.ru_utime) + seconds(u.ru_stime))
}
fn limit_cpu(seconds: f64) -> Result<u64> {
    let deadline = seconds.ceil() as libc::rlim_t;
    let limit = libc::rlimit {
        rlim_cur: deadline,
        rlim_max: deadline + 1,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CPU, &limit) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // The anonymous proof is scratch and must stay within the declared diagnostic budget.
    let size = libc::rlimit {
        rlim_cur: 256 << 20,
        rlim_max: 256 << 20,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &size) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(deadline)
}
fn emit(v: Value) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, &v)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}
fn prove_budget(dir: &Path, b: &Boards, f: &batch::FrozenStage<'_>, seconds: u64) -> Result<Value> {
    ensure!(
        (1..=3600).contains(&seconds),
        "CPU budget must be in 1..=3600"
    );
    let keys = fixture::openings(dir, b.n)?;
    let controls = fixture::controls(dir, b.n)?;
    let statement = batch_statement_digest(f);
    let mut proof = tempfile::tempfile_in(dir)?;
    let started = cpu()?;
    let deadline = limit_cpu(started + seconds as f64)?;
    emit(
        json!({"event":"strict_prover_started","count":b.n,"repetitions":STRICT_REPETITIONS,
        "stage":0,"cpu_before_prover":started,"requested_cpu_seconds":seconds,"absolute_cpu_soft_limit_s":deadline,
        "private_output_limit_bytes":256u64<<20,"circuit":hex::encode(batch_circuit_id()),"statement":hex::encode(statement)}),
    )?;
    let entered = Cell::new(false);
    let facts = argument::prove(&mut proof, &statement, STRICT_REPETITIONS, |c| {
        if !entered.replace(true) {
            emit(json!({"event":"production_argument_evaluating_first_commit","cpu_s":cpu()?}))?;
        }
        checked(batch::predicate(c, f, &keys, &controls))
    })?;
    proof.sync_all()?;
    proof.rewind()?;
    emit(
        json!({"event":"strict_public_verifier_started","bytes":facts.proof_bytes,"cpu_s":cpu()?}),
    )?;
    let dummy = vec![[0; 64]; b.n];
    let switches = vec![false; batch::switch_count(b.n)];
    let verified = argument::verify(&mut proof, &statement, STRICT_REPETITIONS, |c| {
        checked(batch::predicate(c, f, &dummy, &switches))
    })?;
    ensure!(
        facts.proof_bytes == verified.proof_bytes,
        "verification size mismatch"
    );
    Ok(
        json!({"phase":"complete_prove_verify","count":b.n,"strict_verification":true,"proof_bytes":verified.proof_bytes,"cpu_after":cpu()?}),
    )
}
struct ResourceBoards<'a> {
    n: usize,
    before: &'a [u8],
    after: &'a [u8],
    storage: [&'static str; 2],
    touch_boards: bool,
}
fn resource(
    dir: &Path,
    b: ResourceBoards<'_>,
    f: &batch::FrozenStage<'_>,
    freeze_s: f64,
) -> Result<Value> {
    let start = Instant::now();
    let mut c = Circuit::new();
    let native = fixture::controls(dir, b.n)?;
    let mut source = BufReader::new(File::open(dir.join("private/peeled-digests.bin"))?);
    let mut rows: Vec<batch::DigestWires> = Vec::with_capacity(b.n);
    let mut hash = [0; 48];
    for _ in 0..b.n {
        source.read_exact(&mut hash)?;
        rows.push(std::array::from_fn(|i| c.input_byte(hash[i])));
    }
    ensure!(source.read(&mut [0])? == 0, "trailing peeled hashes");
    let switches: Vec<_> = native.iter().map(|&v| c.input(v)).collect();
    let before = c.counts();
    // Only the historical owned-vector diagnostic explicitly retouches all pages.
    if b.touch_boards {
        for data in [b.before, b.after] {
            let s = data
                .iter()
                .step_by(4096)
                .fold(0u64, |a, v| a.wrapping_add(*v as u64));
            std::hint::black_box(s);
        }
    }
    let allocated_s = start.elapsed().as_secs_f64();
    let begin_route = Instant::now();
    checked(frozen_route::measured(&mut c, &mut rows, &switches))?;
    let route_s = begin_route.elapsed().as_secs_f64();
    let after = c.counts();
    let width = checked(rel::board_width(1))?;
    for (wires, next) in rows.iter().zip(b.after.chunks_exact(width)) {
        let actual = wires.map(|byte| c.reveal_byte(byte));
        ensure!(
            actual == rel::hash(&[next]),
            "actual route disagrees with real native successor"
        );
    }
    ensure!(
        after.ands - before.ands == 384 * switches.len() as u64,
        "unexpected route AND count"
    );
    let statement = batch_statement_digest(f);
    let private_inputs = 512 * b.n as u64 + switches.len() as u64;
    let route_ands = after.ands - before.ands;
    let lower = argument::proof_bytes(STRICT_REPETITIONS, private_inputs, route_ands)?;
    Ok(
        json!({"phase":"real_freeze_and_in_place_route_probe","count":b.n,"stage":0,
        "public_board_backings":b.storage,"freeze_seconds":freeze_s,"allocate_and_touch_seconds":allocated_s,"route_seconds":route_s,
        "source_route_sha384":env!("PQMIX_BENCH_ROUTE_SHA384"),"batch_circuit":hex::encode(batch_circuit_id()),"statement":hex::encode(statement),
        "retained_board_bytes":b.before.len()+b.after.len(),"digest_wire_bytes":rows.capacity()*std::mem::size_of::<batch::DigestWires>(),
        "control_wire_bytes":switches.capacity()*std::mem::size_of::<pqmix_specialized::Bit>(),
        "switches":switches.len(),"route_ands":route_ands,"route_xors":after.xors-before.xors,"all_routed_successor_digests_match":true,
        "strict_wire_lower_bound_from_private_inputs_alone_bytes":argument::proof_bytes(STRICT_REPETITIONS,private_inputs,0)?,
        "wire_bytes_from_full_private_input_count_and_this_route_probe_ands":lower,
        "full_batch_proof_generated":false,"batch_proof_verified":false}),
    )
}
fn run() -> Result<Value> {
    let args: Vec<_> = env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("");
    if command == "prepare" && args.len() == 3 {
        return fixture::generate(Path::new(&args[2]), args[1].parse()?);
    }
    let resource_command = matches!(
        command,
        "freeze"
            | "route"
            | "mapped-freeze"
            | "mapped-route"
            | "production-freeze"
            | "production-route"
    );
    ensure!(args.len() == if command == "prove-cutoff" { 3 } else { 2 }
        && (resource_command || matches!(command, "shape" | "prove-cutoff")),
        "usage: pqmix-specialized-bench prepare N NEW_DIR | freeze DIR | route DIR | mapped-freeze DIR | mapped-route DIR | production-freeze DIR | production-route DIR | shape DIR | prove-cutoff DIR CPU_SECONDS");
    let dir = Path::new(&args[1]);
    let start = Instant::now();
    if resource_command {
        pressure::start(dir)?;
    }
    if command.starts_with("production-") {
        let n = u32::from_be_bytes(fixture::fixed(&dir.join("READY"))?);
        let pins: [u8; 96] = fixture::fixed(&dir.join("synthetic-pins.bin"))?;
        let public = pqmix_batch_io::BatchPublic::read(&dir.join("public"), n, 0)?;
        let f = public.freeze(pins[..48].try_into()?, pins[48..].try_into()?)?;
        let elapsed = start.elapsed().as_secs_f64();
        let data = ResourceBoards {
            n: n as usize,
            before: public.predecessor_bytes(),
            after: public.successor_bytes(),
            storage: public.board_backings(),
            touch_boards: false,
        };
        if command == "production-freeze" {
            return Ok(json!({"phase":"production_immutable_loader_and_freeze",
              "public_board_backings":data.storage,"stage":0,"count":n,"freeze_seconds":elapsed,
              "retained_board_bytes":data.before.len()+data.after.len(),
              "statement":hex::encode(batch_statement_digest(&f)),"strict_verification":false}));
        }
        return resource(dir, data, &f, elapsed);
    }
    let mapped = command.starts_with("mapped-");
    let boards = Boards::read(dir, mapped)?;
    let f = boards.freeze()?;
    let freeze = start.elapsed().as_secs_f64();
    match command {
        "freeze" | "mapped-freeze" => Ok(
            json!({"phase":"production_frozen_stage","public_board_backing":if mapped {"private_read_only_mmap"} else {"ordinary_owned_vec"},"stage":0,"count":boards.n,"freeze_seconds":freeze,
            "retained_board_bytes":boards.before.len()+boards.after.len(),"statement":hex::encode(batch_statement_digest(&f)),"strict_verification":false}),
        ),
        "route" | "mapped-route" => {
            if mapped {
                boards.before.after_scan()?;
                boards.after.after_scan()?;
            }
            let name = if mapped {
                "private_read_only_mmap"
            } else {
                "ordinary_owned_vec"
            };
            resource(
                dir,
                ResourceBoards {
                    n: boards.n,
                    before: &boards.before,
                    after: &boards.after,
                    storage: [name; 2],
                    touch_boards: !mapped,
                },
                &f,
                freeze,
            )
        }
        "shape" => {
            let key = fixture::openings(dir, boards.n)?;
            let controls = fixture::controls(dir, boards.n)?;
            let mut c = Circuit::new();
            let ok = checked(batch::predicate(&mut c, &f, &key, &controls))?;
            ensure!(
                c.observe(ok),
                "real native witness failed the full clear predicate"
            );
            let count = c.counts();
            Ok(
                json!({"phase":"clear_shape","count":boards.n,"full_clear_relation":true,"strict_verification":false,
                "gates":count,"stage":0,"switches":controls.len(),"repetitions":STRICT_REPETITIONS,
                "strict_wire_bytes":argument::proof_bytes(STRICT_REPETITIONS,count.inputs,count.ands)?,
                "circuit":hex::encode(batch_circuit_id()),"statement":hex::encode(batch_statement_digest(&f))}),
            )
        }
        "prove-cutoff" => prove_budget(
            dir,
            &boards,
            &f,
            args[2].parse().map_err(|_| anyhow!("invalid CPU budget"))?,
        ),
        _ => bail!("unknown operation"),
    }
}
fn main() -> Result<()> {
    emit(run()?)
}
