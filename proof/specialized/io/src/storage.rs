//! Own a stable byte image even if the submitted file is overwritten or truncated.
use super::{fixed_file, open_regular};
use anyhow::{ensure, Context, Result};
use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    ops::Deref,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
    ptr::NonNull,
};

const FILE_BACKED_AT: usize = 16 * 1024 * 1024;

pub(super) enum BoardBytes {
    Owned(Vec<u8>),
    FileBacked(Mapping),
}

impl BoardBytes {
    pub(super) fn read(path: &Path, expected: usize) -> Result<Self> {
        if expected < FILE_BACKED_AT {
            return Ok(Self::Owned(fixed_file(path, expected)?));
        }
        Ok(Self::FileBacked(Mapping::capture(path, expected, true)?))
    }
    pub(super) fn backing(&self) -> &'static str {
        match self {
            Self::Owned(_) => "small_owned_bytes",
            Self::FileBacked(m) => m.backing,
        }
    }
    pub(super) fn after_scan(&self) {
        if let Self::FileBacked(m) = self {
            m.advise(libc::MADV_DONTNEED);
        }
    }
}
impl Deref for BoardBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(v) => v,
            Self::FileBacked(m) => m.as_slice(),
        }
    }
}

#[cfg(target_os = "macos")]
fn clone_source(source: &File, dir: &Path) -> Result<bool> {
    let directory = File::open(dir)?;
    // Rooted, fresh basename inside the new 0700 directory. fclonefileat uses
    // the already-checked input descriptor, so a renamed input path is irrelevant.
    let rc = unsafe {
        libc::fclonefileat(
            source.as_raw_fd(),
            directory.as_raw_fd(),
            c"cloned".as_ptr(),
            0,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    // A pre-existing destination is impossible in our new private directory.
    if error.raw_os_error() == Some(libc::EEXIST) {
        return Err(error.into());
    }
    Ok(false)
}
#[cfg(not(target_os = "macos"))]
fn clone_source(_source: &File, _dir: &Path) -> Result<bool> {
    Ok(false)
}

fn copy_exact(source: &mut File, path: &Path, expected: usize) -> Result<()> {
    let mut out = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    let mut buf = [0u8; 64 * 1024];
    let mut left = expected;
    while left > 0 {
        let take = left.min(buf.len());
        source
            .read_exact(&mut buf[..take])
            .context("source truncated while copying board")?;
        out.write_all(&buf[..take])?;
        left -= take;
    }
    ensure!(
        source.read(&mut [0])? == 0,
        "source grew while copying board"
    );
    out.flush()?;
    Ok(())
}

pub(super) struct Mapping {
    base: NonNull<u8>,
    length: usize,
    // Holds an unlinked, read-only snapshot. No writable handle or public
    // pathname to this inode survives the construction below.
    _file: File,
    backing: &'static str,
}
// Moving ownership between threads leaves the mapping and its read-only file
// intact. Shared callers can only read the immutable bytes or give residency
// hints. Dropping the sole owner requires that all borrowed slices have ended.
unsafe impl Send for Mapping {}
unsafe impl Sync for Mapping {}

impl Mapping {
    fn capture(path: &Path, expected: usize, allow_clone: bool) -> Result<Self> {
        ensure!(
            expected > 0 && expected <= isize::MAX as usize,
            "invalid board mapping size"
        );
        let mut source = open_regular(path)?;
        let original = source.metadata()?;
        ensure!(
            original.len() == expected as u64,
            "wrong fixed file length for {}",
            path.display()
        );
        let dir = tempfile::Builder::new()
            .prefix("pqmix-board-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir()?;
        let cloned = allow_clone && clone_source(&source, dir.path())?;
        let target = dir.path().join(if cloned { "cloned" } else { "copied" });
        if !cloned {
            copy_exact(&mut source, &target, expected)?;
        }
        let snapshot = open_regular(&target)?;
        let meta = snapshot.metadata()?;
        ensure!(
            meta.len() == expected as u64,
            "snapshot length changed while copying board"
        );
        ensure!(
            (meta.dev(), meta.ino()) != (original.dev(), original.ino()),
            "snapshot must have a separate inode"
        );
        fs::remove_file(&target)?;
        dir.close()?;
        // The private writable descriptor in copy_exact is closed. No links to
        // the snapshot remain; only this read-only descriptor can sustain it.
        ensure!(
            snapshot.metadata()?.nlink() == 0,
            "snapshot still has a link"
        );
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                expected,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                snapshot.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error().into());
        }
        let Some(base) = NonNull::new(mapped.cast()) else {
            unsafe { libc::munmap(mapped, expected) };
            anyhow::bail!("null board mapping address");
        };
        let mapping = Self {
            base,
            length: expected,
            _file: snapshot,
            backing: if cloned {
                "private_cow_snapshot"
            } else {
                "private_streamed_snapshot"
            },
        };
        mapping.advise(libc::MADV_SEQUENTIAL);
        Ok(mapping)
    }

    fn as_slice(&self) -> &[u8] {
        // capture guaranteed the entire mapping names a separate unlinked inode
        // of the exact required length; submitting writers can only change the
        // original inode. The lifetime of the view cannot outlive this Mapping.
        unsafe { std::slice::from_raw_parts(self.base.as_ptr(), self.length) }
    }
    fn advise(&self, how: libc::c_int) {
        // Advisory residency only. On platforms that decline the hint, the
        // same immutable bytes, framing and cryptographic checks still apply.
        unsafe { libc::madvise(self.base.as_ptr().cast(), self.length, how) };
    }
}
impl Drop for Mapping {
    fn drop(&mut self) {
        // Owns exactly the mapping created above. Closing _file releases the
        // last snapshot descriptor after this method returns.
        unsafe { libc::munmap(self.base.as_ptr().cast(), self.length) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_capture_paths_survive_source_mutation_truncation_and_replacement() {
        for allow_clone in [true, false] {
            let area = tempfile::tempdir().unwrap();
            let input = area.path().join("public");
            let expected = (0usize..180_013)
                .map(|i| (i.wrapping_mul(71) % 251) as u8)
                .collect::<Vec<_>>();
            fs::write(&input, &expected).unwrap();
            let m = Mapping::capture(&input, expected.len(), allow_clone).unwrap();
            assert_eq!(m._file.metadata().unwrap().nlink(), 0);
            if !allow_clone {
                assert_eq!(m.backing, "private_streamed_snapshot");
            }
            let mut writer = OpenOptions::new().write(true).open(&input).unwrap();
            writer.write_all(&[0; 61]).unwrap();
            assert_eq!(m.as_slice(), expected);
            writer.set_len(1).unwrap();
            m.advise(libc::MADV_DONTNEED);
            assert_eq!(m.as_slice(), expected);
            assert!(Mapping::capture(&input, expected.len(), allow_clone).is_err());
            fs::remove_file(&input).unwrap();
            fs::write(&input, b"replacement").unwrap();
            assert_eq!(m.as_slice(), expected);
        }
    }
}
