use pqmix_ppat::{
    BoardPin, MAX_BALLOTS, Receipt, run_synthetic, run_synthetic_with_entropy, verify,
};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

fn usage() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: pqmix-ppat {demo|demo-tape} BALLOTS ARCHIVE | verify ARCHIVE INPUT_PIN PUBLICATION_PIN",
    )
}
fn pin_from_hex(s: &str) -> io::Result<BoardPin> {
    if s.len() != 128 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(usage());
    }
    let mut pin = [0; 64];
    for (i, v) in pin.iter_mut().enumerate() {
        *v = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| usage())?;
    }
    Ok(pin)
}

// The destination is created only after every check, flush and sync succeeds.
// Hard-linking the sibling temporary file also refuses an existing destination.
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn demo(count: usize, path: &Path, from_stdin: bool) -> io::Result<()> {
    if !(1..=MAX_BALLOTS).contains(&count) {
        return Err(usage());
    }
    match fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "archive already exists",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(usage)?.to_string_lossy();
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let scratch = Scratch(tmp);
    let mut out = BufWriter::new(f);
    let votes = (0..count).map(|i| 1 + (i % 3) as u8).collect::<Vec<_>>();
    let (receipt, tally) = if from_stdin {
        run_synthetic_with_entropy(&votes, 3, &mut out, io::stdin().lock())?
    } else {
        run_synthetic(&votes, 3, &mut out)?
    };
    out.flush()?;
    out.get_ref().sync_all()?;
    drop(out);
    fs::hard_link(&scratch.0, path)?;
    for (label, pin) in [("pin", receipt.input), ("publication", receipt.publication)] {
        print!("{label}=");
        for b in pin {
            print!("{b:02x}");
        }
        println!();
    }
    println!("tally={:?}", tally.counts);
    Ok(())
}
fn execute() -> io::Result<()> {
    let argv: Vec<_> = std::env::args().skip(1).collect();
    match argv.as_slice() {
        [op, n, p] if op == "demo" || op == "demo-tape" => demo(
            n.parse().map_err(|_| usage())?,
            Path::new(p),
            op == "demo-tape",
        ),
        [op, p, h, end] if op == "verify" => {
            let pin = Receipt {
                input: pin_from_hex(h)?,
                publication: pin_from_hex(end)?,
            };
            let tally = verify(BufReader::new(File::open(p)?), &pin)?;
            println!("verified tally={:?}", tally.counts);
            Ok(())
        }
        _ => Err(usage()),
    }
}
fn main() -> std::process::ExitCode {
    let result = execute();
    if std::env::var_os("PQMIX_REPORT_RSS").is_some() {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            if let Some(line) = status.lines().find(|l| l.starts_with("VmHWM:")) {
                eprintln!("{line}");
            }
        }
    }
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}
