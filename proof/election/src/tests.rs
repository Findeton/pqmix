use crate::{disk, lifecycle, pins, protocol};
use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct Store {
    tmp: TempDir,
    state: PathBuf,
    roles: PathBuf,
    pins: pins::Pins,
}
fn store() -> Store {
    // This synthetic metadata exercises storage and rejection paths exclusively.
    // It has no accepted receipt and supplies no satisfying election execution.
    let tmp = TempDir::new().unwrap();
    let state = tmp.path().join("state");
    let roles = tmp.path().join("roles");
    disk::private_dir(&state).unwrap();
    disk::private_dir(&roles).unwrap();
    for d in ["private", "control", "accepted", "proposals"] {
        disk::private_dir(&state.join(d)).unwrap();
    }
    disk::mark(&state.join("control/writer.lock"), b"lock").unwrap();
    disk::mark(&state.join("control/count"), b"1").unwrap();
    let registration = state.join("registered");
    disk::new_bundle(&registration).unwrap();
    let public = registration.join("public");
    let mut keys = vec![0u8; 9408];
    for i in 0..6 {
        keys[1568 * i + 1567] = i as u8;
    }
    for (name, b) in [
        ("keys.bin", keys),
        ("session.bin", vec![0; 32]),
        ("tag-commitments.bin", vec![0; 144]),
        ("credentials.bin", vec![7; 32]),
    ] {
        fs::write(public.join(name), b).unwrap();
    }
    for i in 0..6 {
        let role = roles.join(if i < 3 {
            format!("mixer-{i}")
        } else {
            format!("trustee-{}", i - 3)
        });
        disk::private_dir(&role).unwrap();
        fs::write(role.join("seed.bin"), [i as u8; 64]).unwrap();
        if i < 3 {
            fs::write(role.join("tag-key.bin"), [i as u8; 32]).unwrap();
            fs::write(role.join("blind.bin"), [0; 32]).unwrap();
        }
    }
    lifecycle::label(&state, &public, &roles).unwrap();
    let pins = pins::candidate(None, &public, 1, None, None).unwrap();
    Store {
        tmp,
        state,
        roles,
        pins,
    }
}
fn private_tools() -> protocol::PublicTools {
    protocol::PublicTools {
        board: PathBuf::from("/no-trusted-board-in-this-negative-test"),
        host: PathBuf::from("/no-verifier-in-this-negative-test"),
    }
}
#[test]
fn external_slots_and_self_pin_mode_are_separate() {
    let s = store();
    let f = s.tmp.path().join("operator-pin.json");
    fs::write(&f, serde_json::to_vec(&s.pins).unwrap()).unwrap();
    assert!(pins::Pins::read(&f, false, &[]).is_err());
    let allowed = pins::Pins::read(&f, true, &[]).unwrap();
    let public = s.state.join("registered/public");
    allowed.verify_registration(&public).unwrap();
    fs::write(public.join("credentials.bin"), [8; 32]).unwrap();
    assert!(allowed.verify_registration(&public).is_err());
    assert!(pins::Pins::read(&f, true, &[s.tmp.path()]).is_err());
}
#[test]
fn strict_receipt_ack_does_not_accept_extra_bytes_or_nonzero_exit() {
    assert!(pins::receipt_ack(true, b"proof_verification=pass\n").is_ok());
    for response in [
        &b""[..],
        &b"proof_verification=pass"[..],
        &b"proof_verification=pass\nextra"[..],
    ] {
        assert!(pins::receipt_ack(true, response).is_err());
    }
    assert!(pins::receipt_ack(false, b"proof_verification=pass\n").is_err());
    // Tests above parse an ACK token only. They never submit or accept a proof.
}
#[test]
fn failed_admission_consistently_retires_all_known_roles_and_blocks_reformation() {
    let s = store();
    let incoming = s.tmp.path().join("incoming");
    disk::new_bundle(&incoming).unwrap();
    fs::write(incoming.join("public/board-0.bin"), vec![0u8; 10044]).unwrap();
    fs::write(incoming.join("public/cast-0.journal"), vec![0u8; 173]).unwrap();
    fs::write(s.roles.join("mixer-0/keep-this"), b"unrelated").unwrap();
    assert!(protocol::admit(&s.state, &incoming, 0, &s.pins, &private_tools()).is_err());
    assert!(s.state.join("control/in-flight").is_file());
    assert!(!s.state.join("accepted/casts").exists());
    for r in fs::read_dir(&s.roles).unwrap() {
        let d = r.unwrap().path();
        assert!(!d.join("seed.bin").exists());
        assert!(!d.join("tag-key.bin").exists());
    }
    assert!(s.roles.join("mixer-0/keep-this").is_file());
    fs::write(incoming.join("public/board-0.bin"), vec![1u8; 10044]).unwrap();
    let called = Cell::new(false);
    assert!(disk::transaction(&s.state, "another admission", || {
        called.set(true);
        Ok(())
    })
    .is_err());
    assert!(!called.get());
    lifecycle::retired_cleanup(&s.state, None).unwrap();
    // An attempted freeze with an authorized count different from the already
    // registered fixed slots is a rejection inside the durable public gate.
    let other = store();
    let mut wrong = other.pins.clone();
    wrong.count = 2;
    assert!(protocol::admit(&other.state, &incoming, 0, &wrong, &private_tools()).is_err());
    assert!(other.state.join("control/in-flight").is_file());
}
#[test]
fn consumed_root_precedes_snapshot_and_no_private_operation_after_rejection() {
    let mut s = store();
    s.pins.roots[0] = Some("ab".repeat(48));
    let missing = s.state.join("accepted/casts");
    disk::new_bundle(&missing).unwrap();
    let role = s.roles.join("mixer-0");
    let p = protocol::Proving {
        fixture: PathBuf::from("/unreachable-role-operation"),
        live: None,
        cache: None,
    };
    assert!(protocol::propose(
        &s.state,
        &s.pins,
        &private_tools(),
        &p,
        Some((0, &role)),
        None
    )
    .is_err());
    assert!(fs::read_to_string(role.join("pqmix-consumed"))
        .unwrap()
        .contains(&"ab".repeat(48)));
    assert!(!role.join("seed.bin").exists());
    assert!(!s.state.join("proposals/stage-0").exists());
    assert!(disk::key_reservation(&role, b"different root").is_err());

    let touched = Cell::new(false);
    assert!(
        protocol::after_verified_predecessor(&private_tools(), &missing, &s.pins, 0, || {
            touched.set(true);
            Ok(())
        })
        .is_err()
    );
    assert!(!touched.get());
}
#[test]
fn crash_marker_blocks_reentry_and_custodian_cleanup_refuses_wrong_role() {
    let s = store();
    let role = s.roles.join("mixer-2");
    assert!(lifecycle::retired_cleanup(&s.state, Some((&role, 2))).is_err());
    let private = s.state.join("private/phase-interrupted");
    disk::private_dir(&private).unwrap();
    fs::write(private.join("unpublished-test-witness"), b"test only").unwrap();
    disk::mark(&s.state.join("control/in-flight"), b"interrupted mix").unwrap();
    let active = lifecycle::acquire(&s.state).unwrap();
    assert!(lifecycle::retired_cleanup(&s.state, None).is_err());
    drop(active);
    assert!(lifecycle::retired_cleanup(&s.state, Some((&role, 3))).is_err());
    assert!(role.join("seed.bin").is_file());
    lifecycle::retired_cleanup(&s.state, Some((&role, 2))).unwrap();
    assert!(!role.join("seed.bin").exists());
    lifecycle::retired_cleanup(&s.state, None).unwrap();
    assert!(!private.exists());
    assert!(s.state.join("control/in-flight").is_file());
}
#[test]
fn atomic_publication_refuses_overwrite_and_private_scratch_can_be_discarded() {
    let s = store();
    let tmp = disk::scratch(&s.state).unwrap();
    let candidate = tmp.path().join("complete");
    disk::new_bundle(&candidate).unwrap();
    fs::write(candidate.join("public/statement"), b"complete").unwrap();
    let target = s.state.join("proposals/casts");
    assert!(!target.exists());
    disk::publish(&candidate, &target).unwrap();
    let second = tmp.path().join("other");
    disk::new_bundle(&second).unwrap();
    assert!(disk::publish(&second, &target).is_err());
    assert_eq!(
        fs::read(target.join("public/statement")).unwrap(),
        b"complete"
    );
}
#[test]
fn wrong_trustee_pair_and_no_verified_final_phase_stop_before_secret_access() {
    let mut s = store();
    assert!(pins::pair("21").is_err());
    s.pins.quorum = Some("12".into());
    s.pins.terminal_root = Some("00".repeat(48));
    let roles = [s.roles.join("trustee-0"), s.roles.join("trustee-1")];
    assert!(protocol::release(
        &s.state,
        &s.pins,
        &private_tools(),
        Path::new("/not-run"),
        Path::new("/not-run"),
        [&roles[0], &roles[1]]
    )
    .is_err());
    assert!(roles
        .iter()
        .all(|r| r.join("seed.bin").is_file() && !r.join("pqmix-consumed").exists()));
    assert!(!s.state.join("released").exists());
}

#[test]
fn explicit_stop_at_idle_prefix_retires_keys_and_preserves_public_history() {
    let s = store();
    let public = s.state.join("registered/public/credentials.bin");
    let initial = fs::read(&public).unwrap();
    let locked = lifecycle::acquire(&s.state).unwrap();
    assert!(lifecycle::abort(&s.state).is_err());
    drop(locked);
    lifecycle::abort(&s.state).unwrap();
    assert!(s.state.join("control/in-flight").is_file());
    assert!(!s.roles.join("trustee-2/seed.bin").exists());
    assert_eq!(fs::read(public).unwrap(), initial);
    assert!(disk::transaction(&s.state, "later", || Ok(())).is_err());
}
