use crate::disk::*;
use anyhow::{ensure, Context, Result};
use std::fs::{self, File};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub fn absolute_new(path: &Path) -> Result<PathBuf> {
    ensure!(!path.exists(), "fresh path required");
    let parent = path
        .parent()
        .filter(|s| !s.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(parent
        .canonicalize()?
        .join(path.file_name().context("missing filename")?))
}
pub fn acquire(state: &Path) -> Result<File> {
    let f = regular(&state.join("control/writer.lock"))?;
    f.try_lock().context("another phase is active")?;
    Ok(f)
}
fn identity(registered: &Path, idx: usize) -> Result<Vec<u8>> {
    ensure!(idx < 6, "unknown role");
    let names = exact(&registered.join("keys.bin"), 6 * 1568)?;
    let key = &names[idx * 1568..(idx + 1) * 1568];
    let session = exact(&registered.join("session.bin"), 32)?;
    Ok(format!(
        "pqmix-managed-role-v1 {} {idx} {}\n",
        hex::encode(session),
        hex::encode(pqmix_relation::hash(&[key]))
    )
    .into_bytes())
}
fn role_name(i: usize) -> String {
    if i < 3 {
        format!("mixer-{i}")
    } else {
        format!("trustee-{}", i - 3)
    }
}
pub fn install_identities(state: &Path, registered: &Path) -> Result<()> {
    for i in 0..6 {
        mark(
            &state.join("control").join(format!("role-id-{i}")),
            &identity(registered, i)?,
        )?;
    }
    Ok(())
}
pub fn label(state: &Path, registered: &Path, roles: &Path) -> Result<()> {
    install_identities(state, registered)?;
    real_dir(roles)?;
    for i in 0..6 {
        let dir = roles.join(role_name(i));
        real_dir(&dir)?;
        let bound = identity(registered, i)?;
        mark(&dir.join("pqmix-managed-role"), &bound)?;
    }
    mark(
        &state.join("control/managed-roles"),
        roles.canonicalize()?.as_os_str().as_bytes(),
    )
}
pub fn identify(state: &Path, dir: &Path, idx: usize) -> Result<()> {
    real_dir(dir)?;
    ensure!(
        idx < 6
            && bytes(&dir.join("pqmix-managed-role"), 512)?
                == bytes(&state.join("control").join(format!("role-id-{idx}")), 512)?,
        "role does not match its registered session and key"
    );
    Ok(())
}
fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}
pub fn unlink_role(state: &Path, dir: &Path, idx: usize) -> Result<()> {
    identify(state, dir, idx)?;
    remove_if_present(&dir.join("seed.bin"))?;
    if idx < 3 {
        remove_if_present(&dir.join("tag-key.bin"))?;
        remove_if_present(&dir.join("blind.bin"))?;
    }
    sync_dir(dir)
}
pub fn managed_cleanup(state: &Path) -> Result<()> {
    let registry = state.join("control/managed-roles");
    if !registry.exists() {
        return Ok(());
    }
    let raw = bytes(&registry, 16 * 1024)?;
    let root = Path::new(std::ffi::OsStr::from_bytes(&raw));
    real_dir(root)?;
    let mut incomplete = false;
    for i in 0..6 {
        let d = root.join(role_name(i));
        if unlink_role(state, &d, i).is_err() {
            incomplete = true;
        }
    }
    ensure!(
        !incomplete,
        "one or more custodians must complete role-local retirement"
    );
    Ok(())
}
pub fn abort(state: &Path) -> Result<()> {
    let _exclusive = acquire(state)?;
    ensure!(
        !state.join("released").exists(),
        "completed release is immutable"
    );
    let stopped = state.join("control/in-flight");
    if !stopped.exists() {
        mark(&stopped, b"explicit scheduler stop")?;
    }
    cleanup_terminal(state, None)
}
pub fn retired_cleanup(state: &Path, role: Option<(&Path, usize)>) -> Result<()> {
    let _exclusive = acquire(state)?;
    ensure!(
        state.join("control/in-flight").is_file() || state.join("released").is_dir(),
        "cleanup requires a terminal failed, interrupted or released session"
    );
    cleanup_terminal(state, role)
}
fn cleanup_terminal(state: &Path, role: Option<(&Path, usize)>) -> Result<()> {
    if let Some((dir, idx)) = role {
        return unlink_role(state, dir, idx);
    }
    let role_result = managed_cleanup(state);
    let private = state.join("private");
    for entry in fs::read_dir(&private)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with("phase-") && entry.file_type()?.is_dir()
        {
            fs::remove_dir_all(entry.path())?;
        }
    }
    sync_dir(&private)?;
    role_result
}
