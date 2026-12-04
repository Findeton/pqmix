//! Alternative backing for the resource diagnostic when anonymous pages cause
//! global pressure. The production frozen-stage function receives the same bytes.
use anyhow::{ensure, Result};
use std::{
    fs::{File, OpenOptions},
    io,
    ops::Deref,
    os::fd::AsRawFd,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    ptr::NonNull,
};

pub struct ReadOnlyMap {
    base: NonNull<u8>,
    length: usize,
    _file: File,
}
impl ReadOnlyMap {
    fn new(path: &Path, length: usize) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        ensure!(
            length > 0 && file.metadata()?.len() == length as u64,
            "wrong immutable board length"
        );
        // This bench opens only its own completed owner-only fixture. No process
        // may truncate or mutate these public files while the mapping is live.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                length,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(io::Error::last_os_error().into());
        }
        let base = NonNull::new(address.cast()).expect("nonzero mapping address");
        let mapped = Self {
            base,
            length,
            _file: file,
        };
        mapped.advise(libc::MADV_SEQUENTIAL)?;
        Ok(mapped)
    }
    fn advise(&self, advice: libc::c_int) -> Result<()> {
        let rc = unsafe { libc::madvise(self.base.as_ptr().cast(), self.length, advice) };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }
}
impl Deref for ReadOnlyMap {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // mmap provided length readable bytes and Drop owns the sole unmap.
        unsafe { std::slice::from_raw_parts(self.base.as_ptr(), self.length) }
    }
}
impl Drop for ReadOnlyMap {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.base.as_ptr().cast(), self.length) };
    }
}
pub enum Input {
    Owned(Vec<u8>),
    Mapped(ReadOnlyMap),
}
impl Input {
    pub fn read(path: &Path, size: usize, mapped: bool) -> Result<Self> {
        if mapped {
            return Ok(Self::Mapped(ReadOnlyMap::new(path, size)?));
        }
        ensure!(path.metadata()?.len() == size as u64, "wrong board length");
        let bytes = std::fs::read(path)?;
        ensure!(bytes.len() == size, "changed board length");
        Ok(Self::Owned(bytes))
    }
    pub fn after_scan(&self) -> Result<()> {
        if let Self::Mapped(m) = self {
            m.advise(libc::MADV_DONTNEED)?;
        }
        Ok(())
    }
}
impl Deref for Input {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(v) => v.as_slice(),
            Self::Mapped(m) => m,
        }
    }
}
