use anyhow::{ensure, Context, Result};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const GUEST_COMMIT: &str = "commit-hash: e638c6cfea1eff5fbbb24a27e60538e3760d21b8";
const TARGET: &str = "riscv32im-risc0-zkvm-elf";

fn cargo(build: &Path, source: &Path, role: &str) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(build)
        .env("CARGO_TARGET_DIR", build.join(format!("{role}-target")))
        .env(
            "CARGO_BUILD_JOBS",
            env::var("CARGO_BUILD_JOBS").unwrap_or_else(|_| "2".into()),
        )
        .args([
            "+1.96.0",
            "build",
            "--release",
            "--locked",
            "--manifest-path",
        ])
        .arg(source.join(role).join("Cargo.toml"));
    cmd
}

fn command_stdout(mut cmd: Command, label: &str) -> Result<String> {
    let output = cmd
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| label.to_owned())?;
    ensure!(
        output.status.success(),
        "{label} failed with {}",
        output.status
    );
    Ok(String::from_utf8(output.stdout)?.trim().into())
}

pub fn run(source: &str, output: &str, compiler: &str) -> Result<()> {
    let source = Path::new(source).canonicalize().context("proof source")?;
    let repo = source
        .parent()
        .context("expected a proof directory in the checkout")?;
    let compiler = Path::new(compiler)
        .canonicalize()
        .context("guest compiler")?;
    fs::create_dir_all(output)?;
    let output = Path::new(output).canonicalize()?;
    ensure!(
        !output.starts_with(repo),
        "build outside the checkout to isolate Cargo configuration"
    );
    let mut version = Command::new(&compiler);
    version.arg("-Vv");
    ensure!(
        command_stdout(version, "guest compiler version")?
            .lines()
            .any(|line| line == GUEST_COMMIT),
        "use the official RISC Zero guest compiler r0.1.97.0"
    );

    let status = cargo(&output, &source, "host")
        .status()
        .context("build host")?;
    ensure!(status.success(), "host build failed with {status}");
    let cargo_home = env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or(
            env::home_dir()
                .context("resolve default CARGO_HOME")?
                .join(".cargo"),
        )
        .canonicalize()?;
    let flags = [
        "-C",
        "passes=lower-atomic",
        "-C",
        "link-arg=-Ttext=0x00200800",
        "-C",
        "link-arg=--fatal-warnings",
        "-C",
        "panic=abort",
        "--cfg",
        "getrandom_backend=\"custom\"",
        "-Zlocation-detail=none",
        &format!("--remap-path-prefix={}=/pqmix", repo.display()),
        &format!("--remap-path-prefix={}=/cargo", cargo_home.display()),
    ]
    .join("\x1f");
    let status = cargo(&output, &source, "guest")
        .env("RUSTC", compiler)
        .env("CARGO_ENCODED_RUSTFLAGS", flags)
        .args(["--target", TARGET])
        .status()
        .context("build guest")?;
    ensure!(status.success(), "guest build failed with {status}");

    let elf = output
        .join("guest-target")
        .join(TARGET)
        .join("release/pqmix-guest");
    let host = output.join("host-target/release/pqmix-proof");
    let temp = tempfile::tempdir_in(&output)?;
    let packed = temp.path().join("combined");
    let mut pack = Command::new(&host);
    pack.arg("pack").arg(elf).arg(&packed);
    let digest = command_stdout(pack, "pack and identify guest")?;
    let required = fs::read_to_string(source.join("image-id.hex"))?;
    ensure!(
        digest == required.trim(),
        "guest image ID mismatch: built {digest}, expected {}",
        required.trim()
    );
    let guest = output.join("pqmix-guest.bin");
    fs::rename(packed, &guest)?;
    println!(
        "image_id={digest}\nhost={}\nguest={}",
        host.display(),
        guest.display()
    );
    Ok(())
}
