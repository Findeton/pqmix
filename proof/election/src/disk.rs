use anyhow::{bail, ensure, Context, Result};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub fn private_dir(path: &Path) -> Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}
pub fn real_dir(path: &Path) -> Result<()> {
    ensure!(fs::symlink_metadata(path)?.is_dir(), "expected directory");
    Ok(())
}
pub fn regular(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    ensure!(f.metadata()?.is_file(), "expected regular file");
    Ok(f)
}
pub fn bytes(path: &Path, max: u64) -> Result<Vec<u8>> {
    let f = regular(path)?;
    ensure!(f.metadata()?.len() <= max, "input too large");
    let mut out = Vec::new();
    f.take(max + 1).read_to_end(&mut out)?;
    ensure!((out.len() as u64) <= max, "input too large");
    Ok(out)
}
pub fn exact(path: &Path, len: usize) -> Result<Vec<u8>> {
    let b = bytes(path, len as u64)?;
    ensure!(b.len() == len, "incorrect fixed-width field");
    Ok(b)
}
pub fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

pub fn mark(path: &Path, content: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(content)?;
    f.sync_all()?;
    sync_dir(path.parent().context("marker parent")?)
}
// APFS can snapshot the opened source into a new inode without duplicating a multi-GB proof.
#[cfg(target_os = "macos")]
fn clone_snapshot(source: &File, target: &Path, expected: u64) -> Result<bool> {
    use std::ffi::CString;
    use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
    let directory = File::open(target.parent().context("proof snapshot parent")?)?;
    let child = CString::new(
        target
            .file_name()
            .context("proof snapshot basename")?
            .as_bytes(),
    )?;
    // Both descriptors remain open, the terminal filename has no slash, and an existing target is never overwritten.
    if unsafe { libc::fclonefileat(source.as_raw_fd(), directory.as_raw_fd(), child.as_ptr(), 0) }
        != 0
    {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            return Err(err.into());
        }
        return Ok(false);
    }
    let cloned = regular(target)?;
    ensure!(
        cloned.metadata()?.len() == expected,
        "source changed during copy-on-write snapshot"
    );
    cloned.set_permissions(fs::Permissions::from_mode(0o600))?;
    cloned.sync_all()?;
    Ok(true)
}
pub fn copy(src: &Path, dst: &Path, min: u64, max: u64) -> Result<()> {
    let f = regular(src)?;
    let len = f.metadata()?.len();
    ensure!((min..=max).contains(&len), "input outside bounds");
    #[cfg(target_os = "macos")]
    if len >= 1 << 20 && clone_snapshot(&f, dst, len)? {
        return Ok(());
    }
    let mut out = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dst)?;
    let actual = io::copy(&mut f.take(max + 1), &mut out)?;
    ensure!(
        actual == len && actual <= max,
        "input changed during snapshot"
    );
    out.sync_all()?;
    Ok(())
}
pub fn limit_copy(src: &Path, dst: &Path, name: &str, n: u32) -> Result<()> {
    let count = u64::from(n);
    let (lo, hi) = match name {
        "keys.bin" => (9408, 9408),
        "session.bin" => (32, 32),
        "tag-commitments.bin" => (144, 144),
        "credentials.bin" => (32 * count, 32 * count),
        "board-0.bin" => (10044 * count, 10044 * count),
        "board-1.bin" => (8400 * count, 8400 * count),
        "board-2.bin" => (6756 * count, 6756 * count),
        "board-3.bin" => (5112 * count, 5112 * count),
        x if x.ends_with(".receipt") => (1, 256 * 1024 * 1024),
        x if x.starts_with("cast-") && x.ends_with(".journal") => (173, 173),
        x if x.starts_with("row-") && x.ends_with(".journal") => (290, 290),
        _ => bail!("unexpected evidence member"),
    };
    copy(&src.join(name), &dst.join(name), lo, hi)
}
pub const REG_FILES: [&str; 4] = [
    "session.bin",
    "keys.bin",
    "tag-commitments.bin",
    "credentials.bin",
];
pub fn reg_copy(src: &Path, dst: &Path, n: u32) -> Result<()> {
    real_dir(src)?;
    for f in REG_FILES {
        limit_copy(src, dst, f, n)?;
    }
    Ok(())
}
pub fn stem(phase: u8, i: u32) -> String {
    if phase == 0 {
        format!("cast-{i}")
    } else {
        format!("row-{}-{i}", phase - 1)
    }
}
pub fn special_batch(
    public: &Path,
    phase: u8,
    p: &crate::pins::Pins,
) -> Result<Option<pqmix_board::CastBatch>> {
    if phase != 0 || p.cast_profile.is_legacy() {
        return Ok(None);
    }
    p.require_profile(p.cast_profile)?;
    Ok(Some(pqmix_board::CastBatch::open(
        public,
        p.count,
        &crate::pins::digest(&p.roster)?,
        &crate::pins::digest(&p.slots)?,
    )?))
}
pub fn phase_copy(src: &Path, dst: &Path, phase: u8, p: &crate::pins::Pins) -> Result<()> {
    let n = p.count;
    let (sp, sr) = (src.join("public"), src.join("receipts"));
    real_dir(&sp)?;
    real_dir(&sr)?;
    let (dp, dr) = (dst.join("public"), dst.join("receipts"));
    if p.cast_profile.is_batched() {
        pqmix_board::stage::check_layout(&sp, &sr, n)?;
    }
    limit_copy(&sp, &dp, &format!("board-{phase}.bin"), n)?;
    if p.cast_profile.is_batched() && phase > 0 {
        let stage = phase - 1;
        let batch = pqmix_board::stage::StrictStage::open(
            &dp,
            n,
            stage,
            &crate::pins::digest(&p.roster)?,
            None,
        )?;
        let raw = batch.raw_anchor();
        let expected = p.cast_profile.phase_pin(&format!("stage{stage}"), &raw);
        ensure!(
            expected == crate::pins::digest(crate::pins::value(&p.stages[stage as usize])?)?,
            "submitted whole-stage snapshot differs from authenticated anchor"
        );
        let len = batch.proof_len()?;
        let name = pqmix_board::stage::proof_name(stage);
        return copy(&sr.join(&name), &dr.join(&name), len, len);
    }
    let mut casts = special_batch(&dp, phase, p)?;
    for i in 0..n {
        let s = stem(phase, i);
        limit_copy(&sp, &dp, &format!("{s}.journal"), n)?;
        let receipt = format!("{s}.receipt");
        if let Some(casts) = casts.as_mut() {
            let journal = exact(&dp.join(format!("{s}.journal")), 173)?;
            let cast = casts.next(i, &journal)?;
            let len = cast.proof_len()?;
            copy(&sr.join(&receipt), &dr.join(&receipt), len, len)?;
        } else {
            limit_copy(&sr, &dr, &receipt, n)?;
        }
    }
    if let Some(casts) = casts {
        casts.finish()?;
    }
    Ok(())
}
pub fn new_bundle(path: &Path) -> Result<()> {
    private_dir(path)?;
    private_dir(&path.join("public"))?;
    private_dir(&path.join("receipts"))
}
pub fn scratch(state: &Path) -> Result<TempDir> {
    Ok(tempfile::Builder::new()
        .prefix("phase-")
        .tempdir_in(state.join("private"))?)
}
pub fn publish(src: &Path, dst: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(dst)
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound),
        "immutable publication already exists"
    );
    for dir in ["public", "receipts"] {
        if src.join(dir).is_dir() {
            sync_dir(&src.join(dir))?;
        }
    }
    sync_dir(src)?;
    fs::rename(src, dst)?;
    sync_dir(dst.parent().context("publication parent")?)
}
// The trusted store permits one transition at a time. Crash or rejection keeps
// this fsynced tombstone. Reopening the session requires an intact, idle store.
pub fn transaction<T>(state: &Path, phase: &str, op: impl FnOnce() -> Result<T>) -> Result<T> {
    transition(state, phase, || Ok(()), op)
}
pub fn transition<T>(
    state: &Path,
    phase: &str,
    precheck: impl FnOnce() -> Result<()>,
    op: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let _exclusive = crate::lifecycle::acquire(state)?;
    ensure!(
        !state.join("control/in-flight").exists(),
        "session already active or permanently stopped"
    );
    ensure!(
        !state.join("released").exists(),
        "this session has already released its tally"
    );
    precheck()?;
    let name = state.join("control/in-flight");
    mark(&name, phase.as_bytes()).context("session already active or permanently stopped")?;
    match op() {
        Err(_) => {
            let cleanup = crate::lifecycle::managed_cleanup(state);
            if cleanup.is_err() {
                bail!("{phase} failed; session stopped; local custodian cleanup required");
            }
            bail!("{phase} failed; session permanently stopped")
        }
        Ok(value) => {
            fs::remove_file(&name)?;
            sync_dir(&state.join("control"))?;
            Ok(value)
        }
    }
}
pub fn key_reservation(role: &Path, record: &[u8]) -> Result<()> {
    real_dir(role)?;
    mark(&role.join("pqmix-consumed"), record).context("role session key already consumed")
}
pub fn retire_mixer(role: &Path) -> Result<()> {
    for name in ["seed.bin", "tag-key.bin", "blind.bin"] {
        match fs::remove_file(role.join(name)) {
            Ok(()) => (),
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
    }
    sync_dir(role)
}
pub fn executable(path: Option<&Path>, evidence: &[&Path]) -> Result<PathBuf> {
    let p = path.context("supply the trusted program's absolute path")?;
    ensure!(p.is_absolute(), "trusted executable path must be absolute");
    let p = p.canonicalize()?;
    let m = p.metadata()?;
    ensure!(
        m.is_file() && m.permissions().mode() & 0o111 != 0,
        "trusted program is not executable"
    );
    for d in evidence {
        if d.exists() {
            ensure!(
                !p.starts_with(d.canonicalize()?),
                "executable inside election data"
            );
        }
    }
    Ok(p)
}
