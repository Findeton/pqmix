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
    assert!(
        !cli()
            .arg("verify")
            .arg(&file)
            .arg(pin)
            .arg("00".repeat(64))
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

#[test]
fn verifies_the_published_three_ballot_interop_vector() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/three-ballots.ppat");
    let result = cli()
        .arg("verify")
        .arg(fixture)
        .arg("689078b19effddd61d99107b0f36aafc53cde2711112bab35969f7aed64cf1c064f76169826f09b4b9169fac22690b313d0d9c40626057b2c8f51bb3588e3cdd")
        .arg("fc4a2a525cb77ad2ef0c17d5117c778a9f8d9a36149d72ce641561cb5e0a67bd0296463ed435d173cb01ea3a710cf20db833aeaaf3f97ad3517ee022e20798ed")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, b"verified tally=[1, 1, 1]\n");
}

#[test]
fn bounded_menu_and_successful_tape_use_the_normal_cli() {
    let dir = Temp::new();
    let file = dir.0.join("maximum-menu.ppat");
    let result = cli()
        .args(["demo-tape", "2"])
        .arg(&file)
        .arg("16")
        .stdin(Stdio::from(fs::File::open("/dev/urandom").unwrap()))
        .output()
        .unwrap();
    assert!(result.status.success());
    let msg = String::from_utf8(result.stdout).unwrap();
    let pin = msg.lines().find_map(|v| v.strip_prefix("pin=")).unwrap();
    let publication = msg
        .lines()
        .find_map(|v| v.strip_prefix("publication="))
        .unwrap();
    let checked = cli()
        .arg("verify")
        .arg(&file)
        .arg(pin)
        .arg(publication)
        .output()
        .unwrap();
    assert!(checked.status.success());
    assert_eq!(
        checked.stdout,
        b"verified tally=[1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]\n"
    );
    for menu in ["0", "1", "17", "999"] {
        assert!(
            !cli()
                .args(["demo", "1"])
                .arg(dir.0.join("bad"))
                .arg(menu)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    assert!(!dir.0.join("bad").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn failed_receipt_output_prevents_archive_publication() {
    let dir = Temp::new();
    let output = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let status = cli()
        .args(["demo", "1"])
        .arg(dir.0.join("unreceipted"))
        .stdout(Stdio::from(output))
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn diagnostic_output_failure_does_not_invalidate_a_published_receipt() {
    let dir = Temp::new();
    let path = dir.0.join("complete");
    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let result = cli()
        .args(["demo", "1"])
        .arg(&path)
        .env("PQMIX_REPORT_RSS", "1")
        .stderr(Stdio::from(full))
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(path.exists());
    assert!(
        String::from_utf8(result.stdout)
            .unwrap()
            .contains("publication=")
    );
}
