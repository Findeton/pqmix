//! Public fixed-board commands for the specialized batch relation.
use anyhow::{ensure, Context, Result};
use pqmix_relation::Hash;
use pqmix_specialized::{argument, batch, batch_statement_digest, Circuit, STRICT_REPETITIONS};
use serde_json::json;
use std::path::Path;
#[path = "../batch_io.rs"]
mod batch_io;
use batch_io::{checked, BatchPublic};

const HELP: &str = "Usage
  pqmix-specialized batch pins PUBLIC COUNT STAGE
  pqmix-specialized batch size PUBLIC COUNT STAGE ROSTER ANCHOR
  pqmix-specialized batch prove PUBLIC COUNT STAGE ROSTER ANCHOR PRIVATE_DIR NEW_PROOF
  pqmix-specialized batch verify PUBLIC COUNT STAGE ROSTER ANCHOR PROOF
  pqmix-specialized batch trial-prove R PUBLIC COUNT STAGE ROSTER ANCHOR PRIVATE_DIR NEW_PROOF
  pqmix-specialized batch trial-verify R PUBLIC COUNT STAGE ROSTER ANCHOR PROOF";

fn pin(text: &str) -> Result<Hash> {
    let mut h = [0; 48];
    hex::decode_to_slice(text, &mut h).context("expected a 96-character SHA-384 digest")?;
    Ok(h)
}

pub(super) fn run(args: &[String]) -> Result<()> {
    let command = match args.first().map(String::as_str) {
        None | Some("--help" | "-h" | "help") => {
            println!("{HELP}");
            return Ok(());
        }
        Some(command) => command,
    };
    let mut rest = &args[1..];
    let trial = matches!(command, "trial-prove" | "trial-verify");
    let reps = if trial {
        let r = rest.first().context(HELP)?.parse::<u16>()?;
        ensure!(
            (1..STRICT_REPETITIONS).contains(&r),
            "trial repetitions must be between 1 and 511"
        );
        rest = &rest[1..];
        r
    } else {
        STRICT_REPETITIONS
    };
    let arity = match command {
        "pins" => 3,
        "size" => 5,
        "prove" | "trial-prove" => 7,
        "verify" | "trial-verify" => 6,
        _ => anyhow::bail!(HELP),
    };
    ensure!(rest.len() == arity, HELP);
    let n = rest[1].parse()?;
    let stage = rest[2].parse()?;
    let public = BatchPublic::read(Path::new(&rest[0]), n, stage)?;
    if command == "pins" {
        let p = public.candidate_pins()?;
        println!(
            "{}",
            json!({"kind":"candidate_pins","authenticated":false,"count":n,"stage":stage,"roster":hex::encode(p.roster),"anchor":hex::encode(p.anchor),"predecessor_root":hex::encode(p.predecessor_root),"successor_root":hex::encode(p.successor_root)})
        );
        return Ok(());
    }
    let f = public.freeze(&pin(&rest[3])?, &pin(&rest[4])?)?;
    let statement = batch_statement_digest(&f);
    let dummy = vec![[0; 64]; n as usize];
    let switches = vec![false; batch::switch_count(n as usize)];
    let build_public = |c: &mut Circuit<'_>| checked(batch::predicate(c, &f, &dummy, &switches));
    let mut c = Circuit::new();
    build_public(&mut c)?;
    let shape = c.counts();
    let wire_bytes = argument::proof_bytes(reps, shape.inputs, shape.ands)?;
    if command == "size" {
        println!(
            "{}",
            json!({"kind":"circuit_size","count":n,"stage":stage,"circuit":hex::encode(pqmix_specialized::batch_circuit_id()),"statement":hex::encode(statement),"switches":switches.len(),"gates":shape,"repetitions":reps,"proof_bytes":wire_bytes,"proof_verified":false})
        );
        return Ok(());
    }
    let proving = matches!(command, "prove" | "trial-prove");
    let stats = if proving {
        let (keys, controls) = public.witness(&f, Path::new(&rest[5]))?;
        let path = Path::new(&rest[6]);
        ensure!(
            path.file_name().is_some() && !path.exists(),
            "output proof must be a new file"
        );
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        let result = argument::prove(temp.as_file_mut(), &statement, reps, |c| {
            checked(batch::predicate(c, &f, &keys, &controls))
        })?;
        ensure!(
            result.proof_bytes == wire_bytes && temp.as_file().metadata()?.len() == wire_bytes,
            "generated proof size differs"
        );
        temp.as_file().sync_all()?;
        temp.persist_noclobber(path)
            .context("install new proof without replacing an existing file")?;
        result
    } else {
        let proof = crate::open_regular(Path::new(&rest[5]))?;
        ensure!(
            proof.metadata()?.len() == wire_bytes,
            "wrong proof length for the authorized board and policy"
        );
        argument::verify(proof, &statement, reps, build_public)?
    };
    ensure!(
        stats.inputs == shape.inputs
            && stats.ands == shape.ands
            && stats.xors == shape.xors
            && stats.nots == shape.nots
            && stats.proof_bytes == wire_bytes,
        "proof circuit differs from independently generated public circuit"
    );
    let event = match (proving, trial) {
        (true, false) => "strict_proof_created",
        (false, false) => "strict_proof_verified",
        (true, true) => "trial_proof_created",
        (false, true) => "trial_proof_verified",
    };
    println!(
        "{}",
        json!({"kind":event,"count":n,"stage":stage,"circuit":hex::encode(pqmix_specialized::batch_circuit_id()),"statement":hex::encode(statement),"gates":shape,"repetitions":reps,"proof_bytes":wire_bytes,"strict_verification":!proving&&!trial})
    );
    Ok(())
}
