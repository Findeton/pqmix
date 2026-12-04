use crate::disk::*;
use crate::pins::{self, Pins};
use anyhow::{ensure, Context, Result};
use pqmix_kem::{freeze_terminal, verify_terminal, write_terminal};
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const TERMINAL: &str = "terminal.pqmx";
pub struct PublicTools {
    pub board: PathBuf,
    pub host: Option<PathBuf>,
}
pub struct Proving {
    pub fixture: PathBuf,
    pub live: Option<(PathBuf, PathBuf)>,
    pub cache: Option<PathBuf>,
    pub cache_only: bool,
}
pub fn quiet(c: &mut Command) -> Result<()> {
    let status = c
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(status.success(), "private role operation failed");
    Ok(())
}
fn initialize(state: &Path) -> Result<()> {
    private_dir(state)?;
    for dir in ["control", "private", "accepted", "proposals"] {
        private_dir(&state.join(dir))?;
    }
    mark(
        &state.join("control/writer.lock"),
        b"pqmix local writer lock v1",
    )
}
pub fn adopt(state: &Path, registration: &Path, p: &Pins) -> Result<Value> {
    initialize(state)?;
    transaction(state, "registration", || {
        let tmp = scratch(state)?;
        let target = tmp.path().join("registered");
        new_bundle(&target)?;
        reg_copy(
            &registration.join("public"),
            &target.join("public"),
            p.count,
        )?;
        p.verify_registration(&target.join("public"))?;
        crate::lifecycle::install_identities(state, &target.join("public"))?;
        mark(&state.join("control/count"), p.count.to_string().as_bytes())?;
        mark(
            &state.join("control/cast-profile"),
            p.local_record().as_bytes(),
        )?;
        publish(&target, &state.join("registered"))?;
        Ok(serde_json::json!({"registration":"accepted","count":p.count}))
    })
}
pub fn register(
    state: &Path,
    roles: &Path,
    n: u32,
    fixture: &Path,
    profile: pqmix_board::CastProfile,
) -> Result<Value> {
    pins::sane_count(n)?;
    let role_root = crate::lifecycle::absolute_new(roles)?;
    let state_path = crate::lifecycle::absolute_new(state)?;
    ensure!(
        !role_root.starts_with(&state_path) && !state_path.starts_with(&role_root),
        "role storage and state must be separate"
    );
    initialize(state)?;
    let result = transaction(state, "registration", || {
        let tmp = scratch(state)?;
        let staged = tmp.path().join("registered");
        new_bundle(&staged)?;
        let reg = tmp.path().join("native-registration");
        quiet(
            Command::new(fixture)
                .arg("protocol-prepare")
                .arg(n.to_string())
                .arg(roles)
                .arg(&reg),
        )?;
        reg_copy(&reg, &staged.join("public"), n)?;
        let initial = pins::candidate(None, &staged.join("public"), n, None, None, profile)?;
        mark(
            &state.join("control/cast-profile"),
            initial.local_record().as_bytes(),
        )?;
        crate::lifecycle::label(state, &staged.join("public"), &role_root)?;
        mark(&state.join("control/count"), n.to_string().as_bytes())?;
        publish(&staged, &state.join("registered"))?;
        Ok(serde_json::to_value(initial)?)
    })?;
    sync_dir(state)?;
    sync_dir(
        state
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )?;
    Ok(result)
}
pub fn count(state: &Path) -> Result<u32> {
    let raw = bytes(&state.join("control/count"), 6)?;
    let n = std::str::from_utf8(&raw)?.parse()?;
    pins::sane_count(n)?;
    Ok(n)
}
fn require_registered_profile(state: &Path, p: &Pins) -> Result<()> {
    p.require_profile(p.cast_profile)?;
    let record = state.join("control/cast-profile");
    match std::fs::symlink_metadata(&record) {
        Ok(_) => ensure!(
            bytes(&record, 256)? == p.local_record().as_bytes(),
            "registered cast profile differs"
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && p.cast_profile.is_legacy() => (),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
pub fn name(level: u8) -> String {
    if level == 0 {
        "casts".into()
    } else {
        format!("stage-{}", level - 1)
    }
}
fn accepted(state: &Path, level: u8) -> PathBuf {
    state.join("accepted").join(name(level))
}
pub fn state_prereq(state: &Path, level: u8) -> Result<()> {
    ensure!(level <= 4, "unknown phase");
    let previous = if level == 0 {
        state.join("registered")
    } else {
        accepted(state, level - 1)
    };
    real_dir(&previous).context("prior complete phase required")
}
fn base(state: &Path, dest: &Path, p: &Pins, last: Option<u8>) -> Result<()> {
    ensure!(
        count(state)? == p.count,
        "authenticated fixed slot count changed"
    );
    new_bundle(dest)?;
    reg_copy(
        &state.join("registered/public"),
        &dest.join("public"),
        p.count,
    )?;
    p.verify_registration(&dest.join("public"))?;
    if let Some(k) = last {
        let prior = accepted(state, k);
        for level in 0..=k {
            phase_copy(&prior, dest, level, p)?;
        }
    }
    Ok(())
}
fn certify_generated(
    sources: &Path,
    dest: &Path,
    level: u8,
    p: &Pins,
    tools: &PublicTools,
    local: &Proving,
) -> Result<()> {
    ensure!(
        regular(&sources.join("READY"))?.metadata()?.is_file(),
        "incomplete private generation"
    );
    let source = sources.join("public");
    let public = dest.join("public");
    limit_copy(&source, &public, &format!("board-{level}.bin"), p.count)?;
    if p.cast_profile.is_batched() && level > 0 {
        let stage = level - 1;
        let batch = pqmix_board::stage::StrictStage::open(
            &public,
            p.count,
            stage,
            &pins::digest(&p.roster)?,
            None,
        )?;
        let name = pqmix_board::stage::proof_name(stage);
        let destination = dest.join("receipts").join(&name);
        if let Some(cache) = local.cache.as_ref() {
            let cached = cache.join(&name);
            match std::fs::symlink_metadata(&cached) {
                Ok(_) => {
                    let len = batch.proof_len()?;
                    return copy(&cached, &destination, len, len);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
                Err(err) => return Err(err.into()),
            }
        }
        ensure!(!local.cache_only, "required whole-stage argument is absent");
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&destination)?;
        // The native private staging directory supplies the openings and permutation to the whole-stage prover.
        // The public bundle receives the successor board and the single proof.
        return batch.prove(&sources.join("private"), &mut out);
    }
    let mut casts = special_batch(&public, level, p)?;
    for i in 0..p.count {
        let stem = stem(level, i);
        let filename = format!("{stem}.journal");
        limit_copy(&source, &public, &filename, p.count)?;
        let journal = public.join(filename);
        let receipt = dest.join("receipts").join(format!("{stem}.receipt"));
        let cached = local
            .cache
            .as_ref()
            .map(|d| d.join(format!("{stem}.receipt")));
        let cast = casts
            .as_mut()
            .map(|batch| batch.next(i, &exact(&journal, 173)?))
            .transpose()?;
        let supplied = match cached {
            Some(path) => match std::fs::symlink_metadata(&path) {
                Ok(_) => {
                    if let Some(cast) = cast.as_ref() {
                        let len = cast.proof_len()?;
                        copy(&path, &receipt, len, len)?;
                    } else {
                        copy(&path, &receipt, 1, 256 * 1024 * 1024)?;
                    }
                    true
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => return Err(e.into()),
            },
            None => false,
        };
        if let Some(cast) = cast {
            if !supplied {
                ensure!(
                    !local.cache_only,
                    "required specialized cast argument is absent"
                );
                let witness = exact(
                    &sources.join("private").join(format!("{stem}.witness")),
                    cast.witness_len(),
                )?;
                let mut out = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&receipt)?;
                cast.prove(&witness, &mut out)?;
                out.sync_all()?;
            }
            // The independently launched board verifier checks every cast against its frozen board.
            continue;
        }
        let host = tools
            .host
            .as_deref()
            .context("RISC Zero proof verifier required")?;
        if !supplied {
            let (guest, r0vm) = local
                .live
                .as_ref()
                .context("required cache receipt is absent")?;
            quiet(
                Command::new(host)
                    .arg("prove")
                    .arg(guest)
                    .arg(sources.join("private").join(format!("{stem}.witness")))
                    .arg(&journal)
                    .arg(&receipt)
                    .env("PQMIX_R0VM", r0vm),
            )?;
        }
        // The receipt's source changes no verifier condition. The independent
        // board pass below re-derives all public statements from board bytes.
        pins::receipt_ok(host, &journal, &receipt)?;
        regular(&receipt)?.sync_all()?;
    }
    if let Some(casts) = casts {
        casts.finish()?;
    }
    Ok(())
}
pub(crate) fn after_verified_predecessor<T>(
    tools: &PublicTools,
    bundle: &Path,
    p: &Pins,
    s: u8,
    open: impl FnOnce() -> Result<T>,
) -> Result<T> {
    pins::prefix(&tools.board, tools.host.as_deref(), bundle, p, s)?;
    open()
}
pub fn propose(
    state: &Path,
    p: &Pins,
    tools: &PublicTools,
    local: &Proving,
    role: Option<(u8, &Path)>,
    choices: Option<&Path>,
) -> Result<Value> {
    require_registered_profile(state, p)?;
    let level = role.map_or(0, |(s, _)| s + 1);
    let dst = state.join("proposals").join(name(level));
    let authorized_root = role
        .map(|(s, _)| pins::value(&p.roots[s as usize]))
        .transpose()?;
    let stage = if level == 0 { "casting" } else { "mixing" };
    transition(
        state,
        stage,
        || {
            state_prereq(state, level)?;
            ensure!(
                !dst.exists() && !accepted(state, level).exists(),
                "phase already proposed or frozen"
            );
            Ok(())
        },
        || {
            if let Some((s, r)) = role {
                // This durable, role-local one-use record precedes every input
                // snapshot, header scan, acceptance check and private decapsulation.
                crate::lifecycle::identify(state, r, usize::from(s))?;
                let record = format!(
                    "v1\n{}\n{}\n{}\n{s}\n{}\n",
                    p.roster,
                    p.slots,
                    p.count,
                    authorized_root.unwrap()
                );
                key_reservation(r, record.as_bytes())?;
            }
            let result = (|| {
                let tmp = scratch(state)?;
                let bundle = tmp.path().join("bundle");
                let native = tmp.path().join("private-output");
                base(state, &bundle, p, level.checked_sub(1))?;
                let mut cmd = Command::new(&local.fixture);
                if let Some((s, r)) = role {
                    // The callback has the only access to the decapsulating routine.
                    // All public gates run before it can inspect the role secret.
                    after_verified_predecessor(tools, &bundle, p, s, || {
                        quiet(
                            cmd.arg("protocol-mix")
                                .arg(s.to_string())
                                .arg(r)
                                .arg(bundle.join("public"))
                                .arg(&native),
                        )
                    })?;
                } else {
                    cmd.arg("protocol-cast")
                        .arg(bundle.join("public"))
                        .arg(&native);
                    if let Some(c) = choices {
                        cmd.arg(c);
                    }
                    quiet(&mut cmd)?;
                }
                certify_generated(&native, &bundle, level, p, tools, local)?;
                // An honest proposer verifies its own complete output. This local
                // candidate pin cannot authenticate a phase for subsequent users.
                let candidate = pins::candidate(
                    Some(&tools.board),
                    &bundle.join("public"),
                    p.count,
                    Some(level),
                    None,
                    p.cast_profile,
                )?;
                pins::audited(
                    &tools.board,
                    tools.host.as_deref(),
                    &bundle,
                    &candidate,
                    Some(level),
                )?;
                if let Some((_, r)) = role {
                    retire_mixer(r)?;
                }
                publish(&bundle, &dst)?;
                Ok(serde_json::to_value(candidate)?)
            })();
            if result.is_err() {
                if let Some((_, r)) = role {
                    let _ = retire_mixer(r);
                }
            }
            result
        },
    )
}
pub fn admit(
    state: &Path,
    source: &Path,
    level: u8,
    p: &Pins,
    tools: &PublicTools,
) -> Result<Value> {
    require_registered_profile(state, p)?;
    let dst = accepted(state, level);
    // Missing or rejected submitted records are visible to their submitter;
    // a frozen candidate's failed admission permanently consumes this session.
    transition(
        state,
        "admission",
        || {
            state_prereq(state, level)?;
            ensure!(!dst.exists(), "phase already frozen");
            Ok(())
        },
        || {
            let tmp = scratch(state)?;
            let bundle = tmp.path().join("frozen");
            base(state, &bundle, p, level.checked_sub(1))?;
            phase_copy(source, &bundle, level, p)?;
            pins::prefix(&tools.board, tools.host.as_deref(), &bundle, p, level)?;
            if level == 3 {
                pins::audited(&tools.board, tools.host.as_deref(), &bundle, p, None)?;
            }
            publish(&bundle, &dst)?;
            Ok(json!({"admitted":name(level),"count":p.count}))
        },
    )
}
pub fn release(
    state: &Path,
    p: &Pins,
    tools: &PublicTools,
    fixture: &Path,
    opener: &Path,
    roles: [&Path; 2],
) -> Result<Value> {
    require_registered_profile(state, p)?;
    let q = pins::pair(pins::value(&p.quorum)?)?;
    let expected = pins::digest(pins::value(&p.terminal_root)?)?;
    let dst = state.join("released");
    transition(
        state,
        "release",
        || state_prereq(state, 4),
        || {
            let tmp = scratch(state)?;
            let bundle = tmp.path().join("complete");
            base(state, &bundle, p, Some(3))?;
            pins::prefix(&tools.board, tools.host.as_deref(), &bundle, p, 3)?;
            pins::audited(&tools.board, tools.host.as_deref(), &bundle, p, None)?;
            let public = bundle.join("public");
            let h = pins::header(&public, p)?;
            let board = public.join("board-3.bin");
            ensure!(
                freeze_terminal(&h, regular(&board)?)? == expected,
                "unauthorized terminal board or quorum"
            );
            // No trustee operation is called until the frozen quorum-specific board
            // and its complete chain have been checked against authenticated pins.
            let mut sources = Vec::new();
            for (i, role) in roles.iter().enumerate() {
                crate::lifecycle::identify(state, role, usize::from(q[i] - 1) + 3)?;
                let record = format!(
                    "v1\n{}\n{}\n{}\n",
                    p.roster,
                    pins::value(&p.terminal_root)?,
                    q[i]
                );
                key_reservation(role, record.as_bytes())?;
                let path = tmp.path().join(format!("private-share-{i}"));
                quiet(
                    Command::new(fixture)
                        .arg("protocol-release")
                        .arg((q[i] - 1).to_string())
                        .arg(role)
                        .arg(&public)
                        .arg(&path),
                )?;
                let f = regular(&path)?;
                ensure!(
                    f.metadata()?.len() == 64 * u64::from(p.count),
                    "incomplete trustee batch"
                );
                sources.push(f);
            }
            let terminal = public.join(TERMINAL);
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&terminal)?;
            write_terminal(&h, &expected, regular(&board)?, &mut out, |_, t, _| {
                let k = if t == usize::from(q[0] - 1) {
                    0
                } else if t == usize::from(q[1] - 1) {
                    1
                } else {
                    return Err(std::io::Error::other("unexpected trustee"));
                };
                let mut opening = [0; 64];
                sources[k].read_exact(&mut opening)?;
                Ok(opening)
            })?;
            out.sync_all()?;
            let independent = pins::tally(
                &tools.board,
                tools.host.as_deref(),
                opener,
                &bundle,
                &terminal,
                p,
            )?;
            let direct = verify_terminal(regular(&terminal)?, &expected)?;
            ensure!(
                serde_json::to_value(direct.counts)? == independent["counts"],
                "different reconstructed totals"
            );
            for (i, r) in roles.iter().enumerate() {
                crate::lifecycle::unlink_role(state, r, usize::from(q[i] - 1) + 3)?;
            }
            // A nonparticipating or separately held role is unnecessary for a
            // two-trustee release. Its custodian can retire it from the terminal state.
            let _ = crate::lifecycle::managed_cleanup(state);
            publish(&bundle, &dst)?;
            Ok(independent)
        },
    )
}
pub fn verify(data: &Path, p: &Pins, tools: &PublicTools, opener: &Path) -> Result<Value> {
    pins::value(&p.quorum)?;
    pins::value(&p.terminal_root)?;
    pins::prefix(&tools.board, tools.host.as_deref(), data, p, 3)?;
    pins::tally(
        &tools.board,
        tools.host.as_deref(),
        opener,
        data,
        &data.join("public").join(TERMINAL),
        p,
    )
}
