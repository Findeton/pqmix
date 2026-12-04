use crate::board::{Phase, Snapshot};
use crate::verify::{authenticate, terminal_pin, trusted_binary};
use crate::Cli;
use clap::Parser;
use pqmix_relation as rel;
use sha2::{Digest, Sha384};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct Fixture {
    scratch: TempDir,
    public: PathBuf,
    receipts: PathBuf,
    rows: Vec<Vec<Vec<u8>>>,
}

impl Fixture {
    fn new() -> Self {
        let scratch = tempfile::tempdir().unwrap();
        let public = scratch.path().join("public");
        let receipts = scratch.path().join("receipts");
        fs::create_dir(&public).unwrap();
        fs::create_dir(&receipts).unwrap();
        fs::write(
            public.join("session.bin"),
            core::array::from_fn::<_, 32, _>(|i| i as u8),
        )
        .unwrap();
        let mut keys = Vec::new();
        for id in 0..6 {
            keys.extend_from_slice(&[0; 1536]);
            keys.extend_from_slice(&[id; 32]);
        }
        fs::write(public.join("keys.bin"), keys).unwrap();
        fs::write(public.join("tag-commitments.bin"), [0; 144]).unwrap();
        fs::write(
            public.join("credentials.bin"),
            [[0; 32], [1; 32], [2; 32]].concat(),
        )
        .unwrap();
        let mut rows = Vec::new();
        for b in 0..4 {
            let data: Vec<_> = (0..3)
                .map(|i| {
                    let mut row = vec![0; rel::board_width(b).unwrap()];
                    row[0] = b;
                    row[1] = i;
                    row
                })
                .collect();
            fs::write(public.join(format!("board-{b}.bin")), data.concat()).unwrap();
            rows.push(data);
        }
        let result = Self {
            scratch,
            public,
            receipts,
            rows,
        };
        let snap = result.read(Phase::Chain);
        for i in 0..3 {
            fs::write(
                result.public.join(format!("cast-{i}.journal")),
                snap.cast_statement(i),
            )
            .unwrap();
            for stage in 0..3 {
                let mut tag = [0; 48];
                tag[..2].copy_from_slice(&[stage, i as u8]);
                fs::write(
                    result.public.join(format!("row-{stage}-{i}.journal")),
                    snap.row_statement(stage, i, &tag),
                )
                .unwrap();
            }
        }
        result
    }

    fn read(&self, phase: Phase) -> Snapshot {
        Snapshot::read(&self.public, 3, phase, None).unwrap()
    }

    fn terminal(&self, snap: &Snapshot) -> (Vec<u8>, [u8; 48]) {
        let mut head = b"PQMXKEM\x01\x01".to_vec();
        head.extend(3u32.to_be_bytes());
        head.extend([1, 3]);
        head.extend(snap.roster.session);
        head.extend(snap.roster.ids.concat());
        let mut h = Sha384::new();
        h.update(b"pqmix/terminal-board/v1");
        h.update(&head);
        for row in &self.rows[3] {
            head.extend(row);
            head.extend([0; 128]);
            h.update(row);
        }
        (head, h.finalize().into())
    }
}

#[test]
fn all_casts_and_rows_match_canonical_journal_widths() {
    let f = Fixture::new();
    let snap = f.read(Phase::Chain);
    assert_eq!(snap.pins.len(), 6);
    let mut statements = Vec::new();
    snap.visit_statements(Phase::Chain, |name, expected| {
        statements.push((name.to_owned(), expected.len()));
        Ok(())
    })
    .unwrap();
    assert_eq!(statements.len(), 12);
    assert!(statements[..3].iter().all(|(_, size)| *size == 173));
    assert!(statements[3..].iter().all(|(_, size)| *size == 290));
    assert_eq!(f.read(Phase::Casts).pins["casts"], snap.pins["casts"]);
    assert_eq!(f.read(Phase::Stage(1)).pins["stage1"], snap.pins["stage1"]);
}

#[test]
fn positional_non_power_of_two_root_includes_padding() {
    let f = Fixture::new();
    let snap = f.read(Phase::Chain);
    let session = snap.roster.session;
    let n = 3u32.to_be_bytes();
    let leaves: Vec<_> = f.rows[0]
        .iter()
        .enumerate()
        .map(|(i, r)| {
            rel::hash(&[
                b"pqmix/proof/v1/leaf",
                &session,
                &[0],
                &n,
                &(i as u32).to_be_bytes(),
                &rel::hash(&[r]),
            ])
        })
        .collect();
    let pad = rel::hash(&[
        b"pqmix/proof/v1/pad",
        &session,
        &[0],
        &n,
        &3u32.to_be_bytes(),
    ]);
    let node = |a: &[u8; 48], b: &[u8; 48]| rel::hash(&[b"pqmix/proof/v1/node", a, b]);
    assert_eq!(
        snap.boards[&0].root,
        node(&node(&leaves[0], &leaves[1]), &node(&leaves[2], &pad))
    );
}

#[test]
fn declared_population_and_exact_record_framing() {
    let f = Fixture::new();
    let path = f.public.join("board-0.bin");
    let good = fs::read(&path).unwrap();
    for n in [0, 2, 100001] {
        assert!(Snapshot::read(&f.public, n, Phase::Stage(0), None).is_err());
    }
    for bad in [
        good[..good.len() - 1].to_vec(),
        [good.as_slice(), b"x"].concat(),
    ] {
        fs::write(&path, bad).unwrap();
        assert!(Snapshot::read(&f.public, 3, Phase::Stage(0), None).is_err());
    }
}

#[test]
fn registered_roster_and_distinct_public_handles() {
    let f = Fixture::new();
    assert!(Snapshot::read(&f.public, 3, Phase::Chain, Some(&[99; 48])).is_err());
    fs::write(f.public.join("credentials.bin"), [0; 96]).unwrap();
    assert!(Snapshot::read(&f.public, 3, Phase::Casts, None).is_err());
}

#[test]
fn public_keys_must_be_canonical_and_distinct() {
    let f = Fixture::new();
    let path = f.public.join("keys.bin");
    let good = fs::read(&path).unwrap();
    let mut wrong = good.clone();
    wrong[0] = 0xff;
    wrong[1] = 0xff;
    fs::write(&path, wrong).unwrap();
    assert!(Snapshot::read(&f.public, 3, Phase::Chain, None).is_err());
    let mut duplicate = good.clone();
    duplicate[1568..3136].copy_from_slice(&good[..1568]);
    fs::write(&path, duplicate).unwrap();
    assert!(Snapshot::read(&f.public, 3, Phase::Chain, None).is_err());
}

#[test]
fn duplicate_mixer_inputs_fail_at_every_freeze_before_receipts() {
    let f = Fixture::new();
    for (number, phases) in [
        (0, [Phase::Casts, Phase::Stage(0)]),
        (1, [Phase::Stage(0), Phase::Stage(1)]),
        (2, [Phase::Stage(1), Phase::Stage(2)]),
    ] {
        let path = f.public.join(format!("board-{number}.bin"));
        let mut rows = f.rows[number].clone();
        rows[1][..1568].copy_from_slice(&f.rows[number][0][..1568]);
        fs::write(&path, rows.concat()).unwrap();
        for phase in phases {
            assert!(Snapshot::read(&f.public, 3, phase, None).is_err());
        }
        fs::write(&path, f.rows[number].concat()).unwrap();
    }
}

#[test]
fn authenticated_slot_order_cannot_change() {
    let f = Fixture::new();
    let first = f.read(Phase::Stage(0));
    let mut rows = f.rows[1].clone();
    rows.swap(0, 1);
    fs::write(f.public.join("board-1.bin"), rows.concat()).unwrap();
    let reordered = f.read(Phase::Stage(0));
    assert!(reordered
        .require_pin(Phase::Stage(0), &first.pins["stage0"])
        .is_err());
    assert!(reordered
        .visit_statements(Phase::Stage(0), |_, _| Ok(()))
        .is_err());
    fs::write(f.public.join("cast-0.journal"), b"invalid").unwrap();
    assert!(f
        .read(Phase::Casts)
        .visit_statements(Phase::Casts, |_, _| Ok(()))
        .is_err());
}

#[test]
fn repeated_row_tag_rejects_the_entire_stage() {
    let f = Fixture::new();
    let snap = f.read(Phase::Stage(2));
    let copy = fs::read(f.public.join("row-2-0.journal")).unwrap();
    let path = f.public.join("row-2-1.journal");
    let mut row = fs::read(&path).unwrap();
    row[242..].copy_from_slice(&copy[242..]);
    fs::write(path, row).unwrap();
    assert!(snap
        .visit_statements(Phase::Stage(2), |_, _| Ok(()))
        .is_err());
}

#[test]
fn missing_receipts_failing_process_and_empty_acknowledgement() {
    let f = Fixture::new();
    let s = f.read(Phase::Casts);
    let no = Path::new("/usr/bin/false");
    assert!(authenticate(&s, Phase::Casts, &s.pins["casts"], &f.receipts, no).is_err());
    fs::write(
        f.receipts.join("cast-0.receipt"),
        b"invalid synthetic receipt",
    )
    .unwrap();
    assert!(authenticate(&s, Phase::Casts, &s.pins["casts"], &f.receipts, no).is_err());
    assert!(authenticate(
        &s,
        Phase::Casts,
        &s.pins["casts"],
        &f.receipts,
        Path::new("/usr/bin/true")
    )
    .is_err());
}

#[test]
fn terminal_bridge_binds_ciphertexts_quorum_context_and_eof() {
    let f = Fixture::new();
    let snap = f.read(Phase::Chain);
    let (good, root) = f.terminal(&snap);
    let path = f.scratch.path().join("terminal.pqmx");
    fs::write(&path, &good).unwrap();
    let got = terminal_pin(&path, &snap, &root).unwrap();
    assert_eq!(got.root, root);
    assert_eq!(got.quorum, "13");
    assert!(terminal_pin(&path, &snap, &[0; 48]).is_err());
    for i in [9, 13, 15, 47, 335] {
        let mut bytes = good.clone();
        bytes[i] ^= 7;
        fs::write(&path, bytes).unwrap();
        assert!(terminal_pin(&path, &snap, &root).is_err());
    }
    fs::write(&path, [good.as_slice(), b"x"].concat()).unwrap();
    assert!(terminal_pin(&path, &snap, &root).is_err());
}

#[test]
fn observer_selects_explicit_trusted_paths() {
    let n = "00".repeat(48);
    let common = [
        "pub", "receipts", "--count", "3", "--roster", &n, "--anchor", &n,
    ];
    let mut args = vec!["pqmix-board", "--cast-profile", "risc0", "verify-chain"];
    args.extend(common);
    let cli = Cli::try_parse_from(args).unwrap();
    let denied = crate::run(cli.action, cli.cast_profile.unwrap()).unwrap_err();
    assert!(denied.to_string().contains("--verifier"));
    let mut args = vec!["pqmix-board", "verify-tally"];
    args.extend(common);
    args.extend(["--terminal", "file"]);
    let mut missing_opener = args.clone();
    missing_opener.extend(["--terminal-root", &n]);
    assert!(Cli::try_parse_from(missing_opener).is_err());
    args.extend(["--opener", "/usr/bin/false"]);
    let error = Cli::try_parse_from(args.iter().copied()).err().unwrap();
    assert_eq!(error.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    assert!(error.to_string().contains("--terminal-root"));
    args.extend(["--terminal-root", &n]);
    assert!(Cli::try_parse_from(args).is_ok());
    let f = Fixture::new();
    assert!(trusted_binary(Path::new("pqmix-proof"), &f.public, &f.receipts).is_err());
    let fake = f.public.join("untrusted");
    fs::copy("/usr/bin/true", &fake).unwrap();
    assert!(trusted_binary(&fake, &f.public, &f.receipts).is_err());
}

#[test]
fn inspect_only_accesses_named_board_and_returns_candidate_pins() {
    let f = Fixture::new();
    let snap = f.read(Phase::Chain);
    let path = f.public.join("board-3.bin");
    fs::remove_file(path).unwrap();
    let single = f.read(Phase::Board(1));
    assert_eq!(single.pins.len(), 2);
    assert_eq!(single.pins["root1"], snap.boards[&1].root);
    assert!(single
        .visit_statements(Phase::Board(1), |_, _| Ok(()))
        .is_err());
}

// This opt-in case checks published synthetic statements and public terminal
// openings while explicitly keeping the receipt count zero.
#[test]
#[ignore = "set PQMIX_BOARD_CASE and PQMIX_BOARD_OPENER to local synthetic data and a trusted Rust opening verifier"]
fn native_public_fixture_and_terminal_openings() -> anyhow::Result<()> {
    #[derive(serde::Deserialize)]
    struct Case {
        public: PathBuf,
        terminal: PathBuf,
        count: u32,
        roster: String,
        chain: String,
        terminal_root: String,
        counts: [u32; 3],
    }
    let case: Case = serde_json::from_slice(&fs::read(std::env::var("PQMIX_BOARD_CASE")?)?)?;
    let opener = std::env::var("PQMIX_BOARD_OPENER")?;
    let roster = crate::pin(&case.roster).map_err(anyhow::Error::msg)?;
    let chain = crate::pin(&case.chain).map_err(anyhow::Error::msg)?;
    let s = Snapshot::read(&case.public, case.count, Phase::Chain, Some(&roster))?;
    s.require_pin(Phase::Chain, &chain)?;
    let mut matched = 0;
    s.visit_statements(Phase::Chain, |_, _| {
        matched += 1;
        Ok(())
    })?;
    assert_eq!(matched, 4 * case.count);
    let authorized = crate::pin(&case.terminal_root).map_err(anyhow::Error::msg)?;
    let digest = terminal_pin(&case.terminal, &s, &authorized)?;
    assert_eq!(hex::encode(digest.root), case.terminal_root);
    assert!(Path::new(&opener).is_absolute());
    let output = std::process::Command::new(opener)
        .arg("verify")
        .arg("-in")
        .arg(&case.terminal)
        .arg("-root")
        .arg(&case.terminal_root)
        .output()?;
    assert!(output.status.success());
    let opened: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(opened["terminal_root"], case.terminal_root);
    assert_eq!(opened["terminal_openings"], "verified");
    assert_eq!(opened["quorum"], digest.quorum);
    assert_eq!(opened["counts"], serde_json::json!(case.counts));
    assert_eq!(opened["ballots"], case.count);
    println!("matched_statements={matched} terminal_openings=verified receipts_checked=0");
    Ok(())
}

#[test]
fn strict_cast_profile_binds_pins_slots_and_fixed_repetitions() {
    use crate::verify::authenticate_profile;
    use pqmix_board::CastProfile;
    let f = Fixture::new();
    let mut snapshot = f.read(Phase::Casts);
    let historical = snapshot.pins["casts"];
    snapshot.bind_profile(CastProfile::Specialized);
    let strict = snapshot.pins["casts"];
    assert_ne!(strict, historical);
    let ids = fs::read(f.public.join("credentials.bin")).unwrap();
    let slots = rel::hash(&[
        b"pqmix/board/v1/credentials",
        &snapshot.roster.session,
        &3u32.to_be_bytes(),
        &ids,
    ]);
    let verify = |anchor: &rel::Hash, registry: Option<&rel::Hash>| {
        authenticate_profile(
            &snapshot,
            Phase::Casts,
            anchor,
            &f.receipts,
            None,
            CastProfile::Specialized,
            registry,
        )
        .err()
        .expect("negative case must fail")
    };
    assert!(verify(&historical, Some(&slots))
        .to_string()
        .contains("anchor"));
    assert!(verify(&strict, None).to_string().contains("--slots"));
    assert!(verify(&strict, Some(&[9; 48]))
        .to_string()
        .contains("credential"));
    let mut diagnostic_header = Vec::new();
    pqmix_specialized::argument::prove(&mut diagnostic_header, &[0; 48], 1, |c| {
        let x = c.input(true);
        let y = c.input(true);
        Ok(c.and(x, y))
    })
    .unwrap();
    for (bytes, reason) in [
        (b"other proof format".as_slice(), "unknown proof format"),
        (diagnostic_header.as_slice(), "unexpected proof repetitions"),
    ] {
        fs::write(f.receipts.join("cast-0.receipt"), bytes).unwrap();
        let err = verify(&strict, Some(&slots));
        assert!(format!("{err:#}").contains(reason));
    }
    let legacy = f.read(Phase::Casts);
    assert!(legacy.require_pin(Phase::Casts, &strict).is_err());
}

#[test]
fn strict_bulk_cast_checks_each_slot_against_the_snapshot_and_requires_all_slots() {
    use pqmix_board::CastBatch;
    let f = Fixture::new();
    let snapshot = f.read(Phase::Casts);
    let slots = rel::hash(&[
        b"pqmix/board/v1/credentials",
        &snapshot.roster.session,
        &3u32.to_be_bytes(),
        &fs::read(f.public.join("credentials.bin")).unwrap(),
    ]);
    let mut batch = CastBatch::open(&f.public, 3, &snapshot.roster.digest, &slots).unwrap();
    assert!(batch.next(1, &snapshot.cast_statement(1)).is_err());
    batch.next(0, &snapshot.cast_statement(0)).unwrap();
    assert!(batch.finish().is_err());

    let mut batch = CastBatch::open(&f.public, 3, &snapshot.roster.digest, &slots).unwrap();
    let mut modified = snapshot.cast_statement(0);
    modified[100] ^= 1;
    assert!(batch.next(0, &modified).is_err());
}

#[test]
fn registered_circuit_pins_and_publication_layout_distinguish_all_three_policies() {
    use pqmix_board::{stage::check_layout, CastProfile};
    let cast = pqmix_specialized::cast_circuit_id();
    let batch = pqmix_specialized::batch_circuit_id();
    let bad = [7; 48];
    assert!(CastProfile::Risc0.require_circuits(None, None).is_ok());
    assert!(CastProfile::Risc0
        .require_circuits(Some(&cast), None)
        .is_err());
    assert!(CastProfile::Specialized
        .require_circuits(Some(&cast), None)
        .is_ok());
    assert!(CastProfile::Specialized
        .require_circuits(Some(&cast), Some(&batch))
        .is_err());
    let full = CastProfile::SpecializedBatch;
    assert!(full.require_circuits(Some(&cast), Some(&batch)).is_ok());
    for (c, b) in [
        (None, Some(&batch)),
        (Some(&bad), Some(&batch)),
        (Some(&cast), None),
        (Some(&cast), Some(&bad)),
    ] {
        assert!(full.require_circuits(c, b).is_err());
    }
    let f = Fixture::new();
    assert!(check_layout(&f.public, &f.receipts, 3).is_err());
    let mut full_snapshot = f.read(Phase::Chain);
    let base = full_snapshot.pins["chain"];
    full_snapshot.bind_profile(full);
    assert_ne!(base, full_snapshot.pins["chain"]);
    assert_ne!(
        CastProfile::Specialized.phase_pin("chain", &base),
        full_snapshot.pins["chain"]
    );
    let clean = f.scratch.path().join("full-public");
    fs::create_dir(&clean).unwrap();
    for name in ["board-0.bin", "cast-2.journal", "terminal.pqmx"] {
        fs::write(clean.join(name), []).unwrap();
    }
    fs::write(f.receipts.join("stage-2.proof"), []).unwrap();
    check_layout(&clean, &f.receipts, 3).unwrap();
    for name in [
        "row-0-0.receipt",
        "cast-03.receipt",
        "stage-3.proof",
        "stage-0-extra.proof",
    ] {
        fs::write(f.receipts.join(name), []).unwrap();
        assert!(check_layout(&clean, &f.receipts, 3).is_err());
        fs::remove_file(f.receipts.join(name)).unwrap();
    }
    fs::write(clean.join("row-0-0.journal"), []).unwrap();
    assert!(check_layout(&clean, &f.receipts, 3).is_err());
}
