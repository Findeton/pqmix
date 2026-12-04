use pqmix_batch_io::{open_regular, BatchPublic};
use std::{
    ffi::CString,
    fs,
    io::Read,
    os::unix::{ffi::OsStrExt, fs::symlink},
};

#[test]
fn admits_regular_inputs_and_rejects_alternate_file_types_and_lengths() {
    let tmp = tempfile::tempdir().unwrap();
    let regular = tmp.path().join("real");
    fs::write(&regular, b"sample").unwrap();
    let mut data = String::new();
    open_regular(&regular)
        .unwrap()
        .read_to_string(&mut data)
        .unwrap();
    assert_eq!(data, "sample");
    let link = tmp.path().join("symlink");
    symlink(&regular, &link).unwrap();
    assert!(open_regular(&link).is_err());
    assert!(open_regular(tmp.path()).is_err());
    let fifo = tmp.path().join("pipe");
    let name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // The CString lives for the call and the directory is private to the test.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert!(open_regular(&fifo).is_err());
    assert!(BatchPublic::read(tmp.path(), 0, 0).is_err());
    assert!(BatchPublic::read(tmp.path(), 100_001, 0).is_err());
    assert!(BatchPublic::read(tmp.path(), 1, 3).is_err());
    fs::write(tmp.path().join("session.bin"), [0; 33]).unwrap();
    let err = BatchPublic::read(tmp.path(), 1, 0)
        .err()
        .expect("overlong session rejected");
    assert!(err.to_string().contains("wrong fixed file length"));
}

#[test]
fn production_freeze_owns_large_boards_after_input_paths_are_truncated() {
    use ml_kem::{kem::KeyExport, DecapsulationKey1024, Seed};
    use std::io::{BufWriter, Write};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let mut rng = fs::File::open("/dev/urandom").unwrap();
    let mut session = [0; 32];
    rng.read_exact(&mut session).unwrap();
    fs::write(dir.join("session.bin"), session).unwrap();
    let mut key_file = fs::File::create(dir.join("keys.bin")).unwrap();
    for _ in 0..6 {
        let mut seed = [0; 64];
        rng.read_exact(&mut seed).unwrap();
        let key = DecapsulationKey1024::from_seed(Seed::from(seed));
        key_file
            .write_all(&key.encapsulation_key().to_bytes())
            .unwrap();
    }
    drop(key_file);
    fs::write(dir.join("tag-commitments.bin"), [0; 3 * 48]).unwrap();
    const N: u32 = 2048;
    for board in 0..2 {
        let mut out =
            BufWriter::new(fs::File::create(dir.join(format!("board-{board}.bin"))).unwrap());
        let mut row = vec![0; pqmix_relation::board_width(board).unwrap()];
        for slot in 0..N {
            row[..4].copy_from_slice(&slot.to_be_bytes());
            out.write_all(&row).unwrap();
        }
        out.flush().unwrap();
    }
    let b = BatchPublic::read(dir, N, 0).unwrap();
    assert!(b
        .board_backings()
        .iter()
        .all(|k| matches!(*k, "private_cow_snapshot" | "private_streamed_snapshot")));
    let p = b.candidate_pins().unwrap();
    let statement = b.freeze(&p.roster, &p.anchor).unwrap().statement();
    fs::write(dir.join("board-0.bin"), b"replaced public content").unwrap();
    fs::write(dir.join("board-1.bin"), []).unwrap();
    assert_eq!(b.predecessor_bytes().len(), N as usize * 10_044);
    assert_eq!(b.successor_bytes().len(), N as usize * 8_400);
    assert_eq!(
        b.freeze(&p.roster, &p.anchor).unwrap().statement(),
        statement
    );
    assert!(BatchPublic::read(dir, N, 0).is_err());
}

#[test]
fn fips_public_key_check_agrees_with_rustcrypto_on_boundaries_and_arbitrary_rho() {
    use ml_kem::EncapsulationKey1024;
    use pqmix_batch_io::validate_mlkem1024_public_key as validate;
    const WIDTH: usize = 1568;
    assert!(validate(&[0; WIDTH - 1]).is_err());
    assert!(validate(&[0; WIDTH + 1]).is_err());
    // Exercise both sides of each packed nibble and polynomial boundaries.
    for pos in [
        0usize, 1, 254, 255, 256, 257, 510, 511, 512, 513, 766, 767, 768, 769, 1022, 1023,
    ] {
        for v in [0u16, 1, 255, 256, 3327, 3328, 3329, 3330, 4094, 4095] {
            let mut enc = [0; WIDTH];
            let offset = (pos / 2) * 3;
            if pos % 2 == 0 {
                enc[offset] = v as u8;
                enc[offset + 1] = (v >> 8) as u8;
            } else {
                enc[offset + 1] = (v as u8) << 4;
                enc[offset + 2] = (v >> 4) as u8;
            }
            for rho in [0u8, 0xff] {
                enc[WIDTH - 32..].fill(rho);
                let actual = validate(&enc).is_ok();
                assert_eq!(actual, v < 3329);
                assert_eq!(
                    actual,
                    EncapsulationKey1024::new(enc.as_slice().try_into().unwrap()).is_ok()
                );
            }
        }
    }
}

#[test]
fn election_view_domain_uses_the_exact_packed_event_length() {
    use pqmix_batch_io::election_argument::proof_bytes;
    const R: u16 = pqmix_specialized::STRICT_REPETITIONS;
    for events in [0, 10_784, 10_793, 11_984, 15_360] {
        assert_eq!(
            proof_bytes(R, 0, events).unwrap(),
            pqmix_specialized::argument::proof_bytes(R, 0, events).unwrap()
        );
    }
    for events in 10_785..=10_792 {
        assert!(proof_bytes(R, 2_384, events - 2_384).is_err());
    }
    assert!(proof_bytes(R, u64::MAX, 1).is_err());
}

fn view_test_circuit(
    c: &mut pqmix_specialized::Circuit<'_>,
    events: u64,
    witness: bool,
) -> pqmix_specialized::Bit {
    let mut value = c.input(witness);
    let right = c.input(witness);
    // Each AND combines distinct wire IDs, so the builder emits exactly E - 2 ANDs.
    for _ in 2..events {
        value = c.and(value, right);
    }
    value
}

#[test]
fn election_argument_round_trips_strict_proofs_at_view_length_neighbors() {
    use pqmix_batch_io::election_argument;
    use pqmix_specialized::STRICT_REPETITIONS;

    let statement = [41; 48];
    // 251 + ceil(E/8) gives 1,599 and 1,601 bytes respectively.
    for events in [10_784, 10_793] {
        let mut proof = Vec::new();
        let stats = election_argument::prove(&mut proof, &statement, STRICT_REPETITIONS, |c| {
            Ok(view_test_circuit(c, events, true))
        })
        .unwrap();
        assert_eq!((stats.inputs, stats.ands), (2, events - 2));
        assert_eq!(stats.proof_bytes, proof.len() as u64);
        let verified =
            election_argument::verify(proof.as_slice(), &statement, STRICT_REPETITIONS, |c| {
                Ok(view_test_circuit(c, events, false))
            })
            .unwrap();
        assert_eq!(verified, stats);
    }
}

#[test]
fn election_argument_rejects_every_fips_view_length_in_proving_and_verification() {
    use pqmix_batch_io::election_argument;
    use pqmix_specialized::{argument, STRICT_REPETITIONS};

    let statement = [42; 48];
    // These eight event counts all pack to a 1,600-byte view hash input.
    for events in 10_785..=10_792 {
        let mut proof = Vec::new();
        let stats = argument::prove(&mut proof, &statement, STRICT_REPETITIONS, |c| {
            Ok(view_test_circuit(c, events, true))
        })
        .unwrap();
        assert_eq!((stats.inputs, stats.ands), (2, events - 2));
        let ordinary = argument::verify(proof.as_slice(), &statement, STRICT_REPETITIONS, |c| {
            Ok(view_test_circuit(c, events, false))
        })
        .unwrap();
        assert_eq!(ordinary, stats);

        let prover_error =
            election_argument::prove(std::io::sink(), &statement, STRICT_REPETITIONS, |c| {
                Ok(view_test_circuit(c, events, true))
            })
            .unwrap_err();
        let verifier_error =
            election_argument::verify(proof.as_slice(), &statement, STRICT_REPETITIONS, |c| {
                Ok(view_test_circuit(c, events, false))
            })
            .unwrap_err();
        for error in [prover_error, verifier_error] {
            assert_eq!(
                error.root_cause().to_string(),
                "election view length overlaps a FIPS 203 SHAKE256 input",
                "E={events}: {error:#}"
            );
        }
    }
}

#[test]
fn election_argument_checks_middle_response_and_unused_lane() {
    use pqmix_batch_io::election_argument;

    // Nine diagnostic rounds give two response bytes per event and seven unused lanes.
    const ROUNDS: u16 = 9;
    const EVENTS: u64 = 9;
    let statement = [43; 48];
    let mut proof = Vec::new();
    let made = election_argument::prove(&mut proof, &statement, ROUNDS, |c| {
        Ok(view_test_circuit(c, EVENTS, true))
    })
    .unwrap();
    let verify = |bytes: &[u8]| {
        election_argument::verify(bytes, &statement, ROUNDS, |c| {
            Ok(view_test_circuit(c, EVENTS, false))
        })
    };
    assert_eq!(verify(&proof).unwrap(), made);

    // In this single block, the 138-byte header, 9 x 145 commitment/output bytes,
    // and 9 x 256 opening bytes occupy offsets 0..3747. The nine response words
    // occupy offsets 3747..3765. Word index 4 is the middle event, a genuine AND.
    const MIDDLE_LOW: usize = 3_747 + 4 * 2; // Zero-based offset 3,755.
    const MIDDLE_HIGH: usize = MIDDLE_LOW + 1; // Zero-based offset 3,756.
    assert_eq!(proof.len(), 3_765);
    proof[MIDDLE_LOW] ^= 1; // Occupied lane 0.
    let error = verify(&proof).unwrap_err();
    assert!(
        matches!(
            error.root_cause().to_string().as_str(),
            "opened output share mismatch" | "opened commitment mismatch"
        ),
        "{error:#}"
    );
    proof[MIDDLE_LOW] ^= 1;
    assert_eq!(proof[MIDDLE_HIGH] & 0x80, 0);
    proof[MIDDLE_HIGH] |= 0x80; // Unused lane 15 in a nine-round block.
    let error = verify(&proof).unwrap_err();
    assert_eq!(error.root_cause().to_string(), "nonzero unused response bits");
}
