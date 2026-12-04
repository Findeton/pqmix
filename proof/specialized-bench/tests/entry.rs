use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn command(operation: &str, fixture: &Path) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pqmix-specialized-bench"));
    cmd.arg(operation);
    if operation == "prepare" {
        cmd.arg("2");
    }
    cmd.arg(fixture)
        .output()
        .expect("launch the actual benchmark")
}

#[test]
fn production_snapshot_and_route_require_the_genuine_private_fixture_pin() {
    let tmp = tempfile::tempdir().expect("private fixture directory");
    let fixture = tmp.path().join("two");
    assert!(command("prepare", &fixture).status.success());

    let frozen = command("production-freeze", &fixture);
    let routed = command("production-route", &fixture);
    assert!(frozen.status.success() && routed.status.success());
    let freeze: Value = serde_json::from_slice(&frozen.stdout).unwrap();
    let route: Value = serde_json::from_slice(&routed.stdout).unwrap();
    assert_eq!(freeze["statement"], route["statement"]);
    assert_eq!(route["all_routed_successor_digests_match"], true);
    assert_eq!(route["full_batch_proof_generated"], false);
    assert_eq!(route["switches"], 1);

    let path = fixture.join("synthetic-pins.bin");
    let mut altered = fs::read(&path).unwrap();
    altered[95] ^= 1;
    fs::write(path, altered).unwrap();
    for op in ["production-freeze", "production-route"] {
        let rejected = command(op, &fixture);
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("stage anchor mismatch"));
    }
}
