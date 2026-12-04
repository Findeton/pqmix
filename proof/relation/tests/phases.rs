#![cfg(feature = "fixtures")]
use pqmix_relation as rel;
use sha2::{Digest, Sha384};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
struct Temp(PathBuf);
impl Temp {
    fn new() -> Result<Self> {
        let mut nonce = [0; 16];
        fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let p = std::env::temp_dir().join(format!(
            "pqmix-phase-test-{:032x}",
            u128::from_be_bytes(nonce)
        ));
        fs::create_dir(&p)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
        Ok(Self(p))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn cli(work: &Path, args: &[&str], ok: bool) -> Result<()> {
    let res = Command::new(env!("CARGO_BIN_EXE_pqmix-fixture"))
        .current_dir(work)
        .args(args)
        .output()?;
    assert_eq!(
        res.status.success(),
        ok,
        "{args:?}: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    Ok(())
}
fn files(p: &Path) -> Result<BTreeSet<String>> {
    fs::read_dir(p)?
        .map(|f| Ok(f?.file_name().into_string().unwrap()))
        .collect()
}
fn names(a: &[&str]) -> BTreeSet<String> {
    a.iter().map(|s| s.to_string()).collect()
}
fn collected(folder: &Path, public: &Path, base: &str) -> Result<()> {
    let w = fs::read(folder.join("private").join(format!("{base}.witness")))?;
    let j = fs::read(folder.join("public").join(format!("{base}.journal")))?;
    assert_eq!(rel::evaluate(&w)?, j);
    fs::write(public.join(format!("{base}.journal")), j)?;
    Ok(())
}

#[test]
fn phases_through_cli_use_only_their_roles_and_selected_openings() -> Result<()> {
    let temp = Temp::new()?;
    let p = &temp.0;
    cli(p, &["protocol-prepare", "4", "roles", "registration"], true)?;
    assert_eq!(
        files(&p.join("registration"))?,
        names(&[
            "keys.bin",
            "tag-commitments.bin",
            "credentials.bin",
            "session.bin"
        ])
    );
    assert_eq!(
        files(&p.join("roles"))?,
        names(&[
            "mixer-0",
            "mixer-1",
            "mixer-2",
            "trustee-0",
            "trustee-1",
            "trustee-2"
        ])
    );
    assert_eq!(files(&p.join("roles/trustee-2"))?, names(&["seed.bin"]));
    assert_eq!(
        files(&p.join("roles/mixer-0"))?,
        names(&["seed.bin", "blind.bin", "tag-key.bin"])
    );
    let original = fs::read(p.join("registration/keys.bin"))?;
    cli(
        p,
        &["protocol-prepare", "4", "unused", "registration"],
        false,
    )?;
    assert!(!p.join("unused").exists());
    assert_eq!(fs::read(p.join("registration/keys.bin"))?, original);
    cli(
        p,
        &[
            "protocol-release",
            "2",
            "roles/trustee-2",
            "registration",
            "premature",
        ],
        false,
    )?;
    assert!(!p.join("premature").exists());
    fs::write(p.join("invalid"), [1, 2, 3, 7])?;
    cli(
        p,
        &["protocol-cast", "registration", "failed-cast", "invalid"],
        false,
    )?;
    assert!(!p.join("failed-cast").exists());
    fs::write(p.join("choices"), [2, 3, 1, 2])?;
    cli(
        p,
        &["protocol-cast", "registration", "casts", "choices"],
        true,
    )?;
    assert_eq!(
        fs::read(p.join("casts/public/board-0.bin"))?.len(),
        4 * rel::board_width(0)?
    );
    let snapshot = p.join("snapshot");
    fs::create_dir(&snapshot)?;
    for n in files(&p.join("registration"))? {
        fs::copy(p.join("registration").join(&n), snapshot.join(&n))?;
    }
    fs::copy(
        p.join("casts/public/board-0.bin"),
        snapshot.join("board-0.bin"),
    )?;
    for i in 0..4 {
        collected(&p.join("casts"), &snapshot, &format!("cast-{i}"))?;
    }
    cli(
        p,
        &[
            "protocol-mix",
            "0",
            "roles/mixer-1",
            "snapshot",
            "wrong-role",
        ],
        false,
    )?;
    assert!(!p.join("wrong-role").exists());
    for s in 0..3 {
        let dest = format!("mix-{s}");
        cli(
            p,
            &[
                "protocol-mix",
                &s.to_string(),
                &format!("roles/mixer-{s}"),
                "snapshot",
                &dest,
            ],
            true,
        )?;
        let stage = p.join(&dest);
        assert!(stage.join("READY").is_file());
        assert_eq!(files(&stage.join("private"))?.len(), 4);
        let board = format!("board-{}.bin", s + 1);
        fs::copy(stage.join("public").join(&board), snapshot.join(&board))?;
        for i in 0..4 {
            collected(&stage, &snapshot, &format!("row-{s}-{i}"))?;
        }
    }
    for t in [0, 2] {
        cli(
            p,
            &[
                "protocol-release",
                &t.to_string(),
                &format!("roles/trustee-{t}"),
                "snapshot",
                &format!("open-{t}"),
            ],
            true,
        )?;
    }
    assert!(!p.join("open-1").exists());
    let session: [u8; 32] = fs::read(snapshot.join("session.bin"))?.try_into().unwrap();
    let keys = fs::read(snapshot.join("keys.bin"))?;
    let board = fs::read(snapshot.join("board-3.bin"))?;
    let mut ballots = Vec::new();
    let share_width = rel::OVERHEAD + 60;
    let opens = [fs::read(p.join("open-0"))?, fs::read(p.join("open-2"))?];
    for (o, row) in board.chunks_exact(3 * share_width).enumerate() {
        let mut shares = [Vec::new(), Vec::new()];
        for (j, t) in [0, 2].into_iter().enumerate() {
            let id = rel::hash(&[&keys[(3 + t) * rel::KEY_BYTES..(4 + t) * rel::KEY_BYTES]]);
            shares[j] = rel::open_record(
                &session,
                &id,
                3 + t,
                &row[t * share_width..(t + 1) * share_width],
                opens[j][o * 64..(o + 1) * 64].try_into()?,
            )?;
        }
        let mut payload = Vec::new();
        for (x, y) in shares[0].chunks_exact(2).zip(shares[1].chunks_exact(2)) {
            let x = u32::from(u16::from_le_bytes(x.try_into()?));
            let y = u32::from(u16::from_le_bytes(y.try_into()?));
            payload.push(((3 * x + 257 - y) * 129 % 257) as u16);
        }
        assert!(payload[1..].iter().all(|x| *x == 0));
        ballots.push(payload[0]);
    }
    ballots.sort();
    assert_eq!(ballots, vec![1, 2, 2, 3]);
    let old = fs::read(p.join("open-0"))?;
    cli(
        p,
        &[
            "protocol-release",
            "0",
            "roles/trustee-0",
            "snapshot",
            "open-0",
        ],
        false,
    )?;
    assert_eq!(fs::read(p.join("open-0"))?, old);
    let mut corrupted = board;
    let last = corrupted.len() - 1;
    corrupted[last] ^= 1;
    fs::write(snapshot.join("board-3.bin"), corrupted)?;
    cli(
        p,
        &[
            "protocol-release",
            "2",
            "roles/trustee-2",
            "snapshot",
            "failed-release",
        ],
        false,
    )?;
    assert!(!p.join("failed-release").exists());
    let mut predecessor = fs::read(snapshot.join("board-0.bin"))?;
    let width = rel::board_width(0)?;
    let first = predecessor[..rel::KEY_BYTES].to_vec();
    predecessor[width..width + rel::KEY_BYTES].copy_from_slice(&first);
    fs::write(snapshot.join("board-0.bin"), predecessor)?;
    cli(
        p,
        &[
            "protocol-mix",
            "0",
            "roles/mixer-0",
            "snapshot",
            "failed-mix",
        ],
        false,
    )?;
    assert!(!p.join("failed-mix").exists());
    Ok(())
}

#[test]
fn earlier_public_seed_board_remains_byte_exact() -> Result<()> {
    let tmp = Temp::new()?;
    let dir = &tmp.0;
    fs::write(dir.join("seed"), (0u8..32).collect::<Vec<_>>())?;
    cli(dir, &["board", "3", "offline-fixture", "seed"], true)?;
    let public = dir.join("offline-fixture/public");
    let mut h = Sha384::new();
    for f in files(&public)? {
        h.update(f.as_bytes());
        h.update([0]);
        h.update(fs::read(public.join(&f))?);
    }
    assert_eq!(format!("{:x}",h.finalize()),"b88382aa3fc5d12ad202b5740a656541f983c11b2bc0a16051f2d29f0016f5c0c09fe4393c3324afe319357cb5a3fe3c");
    Ok(())
}

#[test]
fn original_trace_study_journals_remain_byte_exact() -> Result<()> {
    let tmp = Temp::new()?;
    let dir = &tmp.0;
    let mut aggregate = Sha384::new();
    for seed in 0..3 {
        let input = format!("pqmix/trace-diagnostic/v1/seed/{seed}");
        let filename = format!("seed-{seed}");
        let out = format!("study-{seed}");
        fs::write(dir.join(&filename), sha2::Sha256::digest(input.as_bytes()))?;
        cli(dir, &["board", "12", &out, &filename], true)?;
        let public = dir.join(out).join("public");
        let read_journal = |name: String| -> Result<_> {
            Ok(Sha384::digest(fs::read(
                public.join(format!("{name}.journal")),
            )?))
        };
        for i in 0..12 {
            aggregate.update(read_journal(format!("cast-{i}"))?);
        }
        for stage in 0..3 {
            for o in 0..12 {
                aggregate.update(read_journal(format!("row-{stage}-{o}"))?);
            }
        }
    }
    // SHA-384 over the 144 binary journal digests in the original public study's CSV order.
    assert_eq!(format!("{:x}",aggregate.finalize()),"2fd5bb87b6ed265aa8365652bacfc0cc70c167d675479a404819367608cfbe943c4019bdc9b685dda0b81b8ac2d2e9bb");
    Ok(())
}
