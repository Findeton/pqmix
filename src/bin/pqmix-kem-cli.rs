//! Repository entry point for the Rust ML-KEM research programs.
use std::{
    env,
    ffi::{OsStr, OsString},
    io,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

struct Program {
    command: &'static str,
    manifest: &'static str,
    binary: &'static str,
    cargo_args: &'static [&'static str],
}

const PROGRAMS: &[Program] = &[
    Program {
        command: "transport",
        manifest: "kem",
        binary: "pqmix-kem",
        cargo_args: &[],
    },
    Program {
        command: "board",
        manifest: "proof/board",
        binary: "pqmix-board",
        cargo_args: &[],
    },
    Program {
        command: "election",
        manifest: "proof/election",
        binary: "pqmix-election",
        cargo_args: &[],
    },
    Program {
        command: "fixture",
        manifest: "proof/relation",
        binary: "pqmix-fixture",
        cargo_args: &["--features", "fixtures"],
    },
    Program {
        command: "proof",
        manifest: "proof/host",
        binary: "pqmix-proof",
        cargo_args: &[],
    },
    Program {
        command: "specialized",
        manifest: "proof/specialized",
        binary: "pqmix-specialized",
        cargo_args: &[],
    },
    Program {
        command: "tools",
        manifest: "proof/tools",
        binary: "pqmix-tools",
        cargo_args: &[],
    },
    Program {
        command: "trace",
        manifest: "proof/diagnostics",
        binary: "pqmix-trace-study",
        cargo_args: &[],
    },
];

fn build(program: &Program, root: &Path, target: &Path) -> io::Result<PathBuf> {
    // The original Ring-LWE workspace has its own frozen vendor directory.
    // Invoking Cargo above all project directories lets the KEM locks resolve
    // using the user's normal Cargo cache, independently of that workspace.
    let build_cwd = root
        .ancestors()
        .last()
        .ok_or_else(|| io::Error::other("invalid source directory"))?;
    let mut cargo = Command::new("cargo");
    cargo
        .current_dir(build_cwd)
        .args([
            "+1.96.0",
            "build",
            "--quiet",
            "--release",
            "--locked",
            "--manifest-path",
        ])
        .arg(root.join(program.manifest).join("Cargo.toml"))
        .arg("--target-dir")
        .arg(target)
        .args(["--bin", program.binary])
        .args(program.cargo_args);
    if env::var_os("CARGO_BUILD_JOBS").is_none() {
        cargo.env("CARGO_BUILD_JOBS", "2");
    }
    let code = cargo.status()?;
    if !code.success() {
        return Err(io::Error::other(format!(
            "Cargo could not build {}",
            program.binary
        )));
    }
    Ok(target
        .join("release")
        .join(format!("{}{}", program.binary, env::consts::EXE_SUFFIX)))
}

fn usage() {
    println!(
        "Run from the repository root:
  ./run.sh kem                         eight-ballot transport and terminal-opening demo
  ./run.sh kem demo [options]          native transport benchmark
  ./run.sh kem verify -in FILE -root HEX
  ./run.sh kem binaries                build Rust programs and print their absolute paths
  ./run.sh kem election [arguments]    receipt-gated synthetic election
  ./run.sh kem board [arguments]       independent public board and receipt verifier
  ./run.sh kem tools [arguments]       build or measure the pinned proof implementation
  ./run.sh kem proof [arguments]       local zkVM host
  ./run.sh kem specialized --help      specialized cast and whole-stage Boolean proofs
  ./run.sh kem fixture [arguments]     private synthetic role and test operations
  ./run.sh kem trace [arguments]       public-seed execution diagnostics"
    );
}

fn run() -> io::Result<ExitCode> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let target = match env::var_os("PQMIX_KEM_TARGET_DIR") {
        Some(path) => env::current_dir()?.join(path),
        None => root.join("target/kem-runtime"),
    };
    let mut arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let head = arguments.first().and_then(|arg| arg.to_str());
    if matches!(head, Some("help" | "--help" | "-h")) {
        usage();
        return Ok(ExitCode::SUCCESS);
    }
    if head == Some("binaries") {
        if arguments.len() != 1 {
            return Err(io::Error::other("binaries takes no arguments"));
        }
        for program in PROGRAMS {
            println!(
                "{}={}",
                program.command,
                build(program, root, &target)?.display()
            );
        }
        return Ok(ExitCode::SUCCESS);
    }
    let explicit = PROGRAMS.iter().find(|p| head == Some(p.command));
    let program = explicit.unwrap_or(&PROGRAMS[0]);
    if explicit.is_some() {
        arguments.remove(0);
    }
    if arguments.is_empty() && program.command == "transport" {
        arguments.push(OsStr::new("demo").to_owned());
    }
    let path = build(program, root, &target)?;
    let mut child = Command::new(path);
    child.args(arguments);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(child.exec())
    }
    #[cfg(not(unix))]
    {
        Ok(ExitCode::from(child.status()?.code().unwrap_or(1) as u8))
    }
}

fn main() -> ExitCode {
    run().unwrap_or_else(|e| {
        eprintln!("pqmix: {e}");
        ExitCode::FAILURE
    })
}
