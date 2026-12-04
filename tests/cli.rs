use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("pqmix-ppat-cli-{}-{id}", std::process::id()));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqmix-ppat"))
}
#[test]
fn separate_cli_process_verifies_and_refuses_wrong_pin_and_overwrite() {
    let dir = Temp::new();
    let file = dir.0.join("public.bin");
    let result = cli().args(["demo", "3"]).arg(&file).output().unwrap();
    assert!(result.status.success());
    let msg = String::from_utf8(result.stdout).unwrap();
    let pin = msg.lines().find_map(|v| v.strip_prefix("pin=")).unwrap();
    let publication = msg
        .lines()
        .find_map(|v| v.strip_prefix("publication="))
        .unwrap();
    let result = cli()
        .arg("verify")
        .arg(&file)
        .arg(pin)
        .arg(publication)
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(result.stdout, b"verified tally=[1, 1, 1]\n");
    let saved = fs::read(&file).unwrap();
    assert!(
        !cli()
            .args(["demo", "1"])
            .arg(&file)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read(&file).unwrap(), saved);
    assert!(
        !cli()
            .arg("verify")
            .arg(&file)
            .arg("00".repeat(64))
            .arg(publication)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        !cli()
            .arg("verify")
            .arg(&file)
            .arg("+1".repeat(64))
            .arg(publication)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
}
#[test]
fn short_entropy_stream_never_publishes_a_partial_archive() {
    let dir = Temp::new();
    let path = dir.0.join("unfinished");
    let mut proc = cli()
        .args(["demo-tape", "1"])
        .arg(&path)
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    proc.stdin.take().unwrap().write_all(&[17; 35]).unwrap();
    assert!(!proc.wait().unwrap().success());
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}
