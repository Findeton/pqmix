use pqmix_kem::*;
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    fs::{self, File},
    io::{self, Cursor, Write},
    path::Path,
    process::Command,
};

const VECTOR: &[u8] = include_bytes!("../../testdata/terminal-mlkem1024-n1.pqmx");
const PIN:&str="c00c175449fb46a28c272b5550858b84fce09a4b0a6bd0f5f14e5d94d3f486865beaf83277a2e32f95c338be5a51d116";

#[test]
fn golden_file_checks_the_historical_wire_and_pinned_root() {
    let pin = parse_root(PIN).unwrap();
    assert_eq!(
        include_str!("../../testdata/terminal-mlkem1024-n1.root").trim(),
        PIN
    );
    assert_eq!(
        hex::encode(Sha256::digest(VECTOR)),
        "ca82e99605c8da47ad09bdc038fcb81a22d194f264a0a759604e6d6448a7a29a"
    );
    let good = verify_terminal(VECTOR, &pin).unwrap();
    assert_eq!(good.counts, [1, 0, 0]);
    assert_eq!(good.quorum, "12");
    assert!(!good.cast_proofs_verified && !good.shuffle_proofs_verified);
    let width = FINAL_WIDTH / 3;
    for (offset, mask) in [
        (0, 1),
        (8, 0xff),
        (15, 1),
        (HEADER_BYTES + 1568, 1),
        (HEADER_BYTES + 1568 + 48 + 12, 1),
        (VECTOR.len() - 1, 1),
    ] {
        let mut b = VECTOR.to_vec();
        b[offset] ^= mask;
        assert!(verify_terminal(&b[..], &pin).is_err());
    }
    let mut untapped = VECTOR.to_vec();
    untapped[HEADER_BYTES + 2 * width + 100] ^= 1;
    assert_eq!(
        verify_terminal(&untapped[..], &pin)
            .unwrap_err()
            .to_string(),
        "terminal board root mismatch"
    );
    // Mixer 0 and unselected trustee 3 are absent from the two share
    // opening contexts. Only the independently supplied terminal root binds
    // these otherwise syntactically valid header changes during this audit.
    for id in [0, 5] {
        let mut changed = VECTOR.to_vec();
        changed[47 + id * 48] ^= 1;
        assert_eq!(
            verify_terminal(&changed[..], &pin).unwrap_err().to_string(),
            "terminal board root mismatch"
        );
    }
    let mut wrong = pin;
    wrong[0] ^= 1;
    assert!(verify_terminal(VECTOR, &wrong).is_err());
    for n in [0, 2, 100001, u32::MAX] {
        let mut b = VECTOR.to_vec();
        b[9..13].copy_from_slice(&n.to_be_bytes());
        assert!(verify_terminal(&b[..], &pin).is_err())
    }
    for pair in [[0, 2], [1, 1], [3, 1], [1, 4], [1, 3]] {
        let mut b = VECTOR.to_vec();
        b[13..15].copy_from_slice(&pair);
        assert!(verify_terminal(&b[..], &pin).is_err())
    }
    let mut b = VECTOR.to_vec();
    b.copy_within(47..95, 95);
    assert!(verify_terminal(&b[..], &pin).is_err());
    let mut b = VECTOR.to_vec();
    b[HEADER_BYTES + FINAL_WIDTH..].rotate_left(64);
    assert!(verify_terminal(&b[..], &pin).is_err());
    assert!(verify_terminal(&VECTOR[..VECTOR.len() - 1], &pin).is_err());
    let mut b = VECTOR.to_vec();
    b.push(0);
    assert!(verify_terminal(&b[..], &pin).is_err());
}
#[test]
fn terminal_authority_checks_whole_board_before_requesting_openings() {
    let header = TerminalHeader::read(VECTOR).unwrap();
    let row = &VECTOR[HEADER_BYTES..HEADER_BYTES + FINAL_WIDTH];
    let pin = parse_root(PIN).unwrap();
    assert_eq!(freeze_terminal(&header, row).unwrap(), pin);
    let calls = Cell::new(0);
    let mut scratch = Vec::new();
    let mut bad = pin;
    bad[1] ^= 1;
    assert!(
        write_terminal(&header, &bad, Cursor::new(row), &mut scratch, |_, _, _| {
            calls.set(calls.get() + 1);
            Ok([0; 64])
        })
        .is_err()
    );
    assert_eq!(calls.get(), 0);
    assert!(scratch.is_empty());
    let mut visited = Vec::new();
    let counts = write_terminal(
        &header,
        &pin,
        Cursor::new(row),
        &mut scratch,
        |n, k, part| {
            visited.push((n, k));
            assert_eq!(n, 0);
            assert_eq!(
                part,
                &row[k * (FINAL_WIDTH / 3)..(k + 1) * (FINAL_WIDTH / 3)]
            );
            let start = HEADER_BYTES + FINAL_WIDTH + k * 64;
            Ok(VECTOR[start..start + 64].try_into().unwrap())
        },
    )
    .unwrap();
    assert_eq!(visited, vec![(0, 0), (0, 1)]);
    assert_eq!(counts, [1, 0, 0]);
    assert_eq!(scratch, VECTOR);
}
#[test]
fn terminal_reordered_on_its_second_pass_requests_no_openings() {
    use std::io::{Read, Seek, SeekFrom};

    struct ReorderedBoard {
        data: Cursor<Vec<u8>>,
        rewinds: usize,
    }
    impl Read for ReorderedBoard {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.data.read(buf)
        }
    }
    impl Seek for ReorderedBoard {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            if to == SeekFrom::Start(0) {
                self.rewinds += 1;
                if self.rewinds == 2 {
                    self.data.get_mut().rotate_left(FINAL_WIDTH);
                }
            }
            self.data.seek(to)
        }
    }
    // Recover the two valid terminal rows from an ordinary ephemeral fixture.
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("example");
    let report = run_demo(2, [1, 2], Some(scratch.path()), Some(&path)).unwrap();
    let pin = parse_root(&report.verification.terminal_root).unwrap();
    let archive = fs::read(path).unwrap();
    assert_eq!(
        verify_terminal(&archive[..], &pin).unwrap().counts,
        [1, 1, 0]
    );
    let header = TerminalHeader::read(&archive[..]).unwrap();
    let mut rows = Vec::with_capacity(2 * FINAL_WIDTH);
    for record in archive[HEADER_BYTES..].chunks_exact(FINAL_WIDTH + 128) {
        rows.extend_from_slice(&record[..FINAL_WIDTH]);
    }
    assert_ne!(&rows[..FINAL_WIDTH], &rows[FINAL_WIDTH..]);
    assert_eq!(freeze_terminal(&header, &rows[..]).unwrap(), pin);
    let mut board = ReorderedBoard {
        data: Cursor::new(rows),
        rewinds: 0,
    };
    let mut calls = 0usize;
    let err = write_terminal(&header, &pin, &mut board, io::sink(), |_, _, _| {
        calls += 1;
        Err(io::Error::other("unexpected opening request"))
    })
    .unwrap_err();
    assert_eq!(board.rewinds, 2);
    assert_eq!(err.to_string(), "terminal board changed after freezing");
    assert_eq!(calls, 0);
}

#[test]
fn ordinary_cli_secret_free_verifier_and_atomic_publication() {
    let exe = env!("CARGO_BIN_EXE_pqmix-kem");
    let dir = tempfile::tempdir().unwrap();
    for text in ["12", "13", "23"] {
        let path = dir.path().join(format!("{text}.pqmx"));
        let demo = Command::new(exe)
            .args([
                "demo",
                "-n",
                "5",
                "-kem",
                "mlkem1024",
                "-quorum",
                text,
                "-tmp",
            ])
            .arg(dir.path())
            .arg("-out")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            demo.status.success(),
            "{}",
            String::from_utf8_lossy(&demo.stderr)
        );
        let result: serde_json::Value = serde_json::from_slice(&demo.stdout).unwrap();
        let pin = result["terminal_root"].as_str().unwrap();
        let public = Command::new(exe)
            .args(["verify", "-in"])
            .arg(&path)
            .args(["-root", pin])
            .output()
            .unwrap();
        assert!(public.status.success());
        let v: serde_json::Value = serde_json::from_slice(&public.stdout).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 7);
        assert_eq!(v["quorum"], text);
        assert_eq!(v["counts"], serde_json::json!([2, 2, 1]));
        assert_eq!(v["terminal_openings"], "verified");
        assert_eq!(v["cast_proofs_verified"], false);
        assert_eq!(v["shuffle_proofs_verified"], false);
        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.len(), HEADER_BYTES + 5 * (FINAL_WIDTH + 128));
        let header = TerminalHeader::read(&bytes[..]).unwrap();
        let mut board = Vec::new();
        for record in bytes[HEADER_BYTES..].chunks_exact(FINAL_WIDTH + 128) {
            board.extend_from_slice(&record[..FINAL_WIDTH])
        }
        assert_eq!(
            hex_digest(&freeze_terminal(&header, &board[..]).unwrap()),
            pin
        );
        let mut shuffled = bytes.clone();
        let w = FINAL_WIDTH + 128;
        shuffled[HEADER_BYTES..HEADER_BYTES + 2 * w].rotate_left(w);
        assert_eq!(
            verify_terminal(&shuffled[..], &parse_root(pin).unwrap())
                .unwrap_err()
                .to_string(),
            "terminal board root mismatch"
        );
        assert!(run_demo(
            1,
            parse_quorum(text).unwrap(),
            Some(dir.path()),
            Some(&path)
        )
        .is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        for args in [
            vec!["verify", "-in", path.to_str().unwrap()],
            vec!["verify", "-in", path.to_str().unwrap(), "-root", "bad"],
            vec!["demo", "-n", "100001"],
            vec!["demo", "-kem", "hqc5"],
        ] {
            let failed = Command::new(exe).args(args).output().unwrap();
            assert!(!failed.status.success());
            assert!(failed.stdout.is_empty());
        }
    }
    let partial = dir.path().join("partial");
    let failed: io::Result<()> = publish_new(&partial, |f| {
        f.write_all(b"partial")?;
        Err(io::Error::other("synthetic failure"))
    });
    assert!(failed.is_err());
    assert!(!partial.exists());
    let existing = dir.path().join("12.pqmx");
    assert!(publish_new(&existing, |f| f.write_all(b"replacement")).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
    assert!(TerminalHeader::read(File::open(existing).unwrap()).is_ok());
}
#[test]
fn actual_cli_also_reads_the_public_vector() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/terminal-mlkem1024-n1.pqmx");
    let o = Command::new(env!("CARGO_BIN_EXE_pqmix-kem"))
        .args(["verify", "-in"])
        .arg(file)
        .args(["-root", PIN])
        .output()
        .unwrap();
    assert!(o.status.success());
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["counts"], serde_json::json!([1, 0, 0]));
}
