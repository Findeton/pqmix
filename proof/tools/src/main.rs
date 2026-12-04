mod build;
mod check;
mod measure;

use anyhow::{bail, Result};
use std::{env, process};

const USAGE: &str = "usage: pqmix-tools build PROOF_DIR BUILD_DIR GUEST_RUSTC\n       pqmix-tools measure [--rss-limit-mib N] REPORT COMMAND [ARG ...]\n       pqmix-tools check-receipt VERIFIER EXPECTED RECEIPT";

fn run() -> Result<i32> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((mode, rest)) = args.split_first() else {
        bail!(USAGE)
    };
    match (mode.as_str(), rest) {
        ("build", [source, output, compiler]) => build::run(source, output, compiler)?,
        ("check-receipt", [host, journal, receipt]) => check::run(host, journal, receipt)?,
        ("measure", args) => return measure::run(args),
        _ => bail!(USAGE),
    }
    Ok(0)
}

fn main() {
    match run() {
        Ok(code) => process::exit(code),
        Err(error) => {
            eprintln!("{error:#}");
            process::exit(1);
        }
    }
}
