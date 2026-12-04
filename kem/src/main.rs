use pqmix_kem::{parse_quorum, parse_root, run_demo, verify_terminal};
use std::{collections::BTreeMap, env, fs::File, io, path::Path};

const HELP:&str="pqmix-kem demo [-n 8] [-kem mlkem1024] [-quorum 12] [-tmp DIR] [-out NEW]\npqmix-kem verify -in FILE -root HEX\nUse a terminal root authenticated before the selected trustees released their openings. Demo prints its own root after release. The terminal check covers the chosen pair and ordered terminal ciphertexts.";
fn execute() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or(HELP)?;
    if matches!(command.as_str(), "--help" | "-h") {
        println!("{HELP}");
        return Ok(());
    }
    let allowed: &[&str] = match command.as_str() {
        "demo" => &["n", "kem", "quorum", "tmp", "out"],
        "verify" => &["in", "root"],
        _ => return Err(HELP.into()),
    };
    let mut flags = BTreeMap::new();
    while let Some(flag) = args.next() {
        if matches!(flag.as_str(), "--help" | "-h") {
            println!("{HELP}");
            return Ok(());
        }
        let name = flag
            .strip_prefix("--")
            .or_else(|| flag.strip_prefix('-'))
            .ok_or("unexpected positional value")?;
        if !allowed.contains(&name) {
            return Err(format!("unknown {command} option {flag}").into());
        }
        let value = args.next().ok_or("option requires a value")?;
        if flags.insert(name.to_owned(), value).is_some() {
            return Err("duplicate option".into());
        }
    }
    let get = |s: &str| flags.get(s).map(String::as_str);
    let out = io::stdout().lock();
    match command.as_str() {
        "demo" => {
            if get("kem").unwrap_or("mlkem1024") != "mlkem1024" {
                return Err("the Rust paper profile uses ML-KEM-1024".into());
            }
            let result = run_demo(
                get("n").unwrap_or("8").parse()?,
                parse_quorum(get("quorum").unwrap_or("12"))?,
                get("tmp").map(Path::new),
                get("out").map(Path::new),
            )?;
            serde_json::to_writer(out, &result)?;
        }
        "verify" => {
            let root = parse_root(
                get("root").ok_or("supply the externally authenticated terminal root")?,
            )?;
            let result = verify_terminal(
                File::open(get("in").ok_or("supply a terminal archive")?)?,
                &root,
            )?;
            serde_json::to_writer(out, &result)?;
        }
        _ => unreachable!(),
    }
    println!();
    Ok(())
}
fn main() {
    if let Err(e) = execute() {
        eprintln!("{e}");
        std::process::exit(1)
    }
}
