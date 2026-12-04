//! Stop the optional large resource probe if macOS reports critical pressure.
//! The outer pqmix-tools meter also applies its process-tree RSS ceiling.
use anyhow::Result;
use std::path::Path;

#[cfg(target_os = "macos")]
fn level() -> std::io::Result<i32> {
    let mut level = 0i32;
    let mut len = std::mem::size_of_val(&level);
    // XNU returns one integer in the specified buffer for this read-only sysctl.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.memorystatus_vm_pressure_level".as_ptr(),
            (&mut level as *mut i32).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(level)
}
#[cfg(target_os = "macos")]
pub fn start(dir: &Path) -> Result<()> {
    let raw: [u8; 4] = std::fs::read(dir.join("READY"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid fixture count"))?;
    if u32::from_be_bytes(raw) < 100_000 {
        return Ok(());
    }
    anyhow::ensure!(level()? < 4, "global critical memory pressure before probe");
    std::thread::Builder::new()
        .name("critical-memory-stop".into())
        .spawn(|| loop {
            std::thread::sleep(std::time::Duration::from_millis(250));
            match level() {
                Ok(v) if v < 4 => {}
                Ok(v) => {
                    eprintln!("resource probe stopped: global memory pressure level {v}");
                    std::process::exit(75);
                }
                Err(e) => {
                    eprintln!("resource probe stopped: global pressure reading failed: {e}");
                    std::process::exit(75);
                }
            }
        })?;
    Ok(())
}
#[cfg(not(target_os = "macos"))]
pub fn start(_dir: &Path) -> Result<()> {
    Ok(())
}
