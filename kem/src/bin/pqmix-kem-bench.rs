//! Measure built native commands. The OS time utility supplies per-child CPU and RSS.
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    env,
    error::Error,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
fn timed(binary: &Path, argv: &[String], visible: &[String], n: u32) -> Result<Value> {
    let time_flag = if cfg!(target_os = "macos") {
        "-l"
    } else if cfg!(target_os = "linux") {
        "-v"
    } else {
        return Err("measurement requires macOS or Linux".into());
    };
    let start = Instant::now();
    let out = Command::new("/usr/bin/time")
        .arg(time_flag)
        .arg(binary)
        .args(argv)
        .output()?;
    let wall = start.elapsed().as_secs_f64();
    let raw = String::from_utf8(out.stderr)?;
    if !out.status.success() {
        return Err(format!("{} failed: {raw}", argv[0]).into());
    }
    let result: Value = serde_json::from_slice(&out.stdout)?;
    let counts: Vec<_> = (0..3).map(|i| (n + 2 - i) / 3).collect();
    if result["counts"] != json!(counts)
        || result["ballots"] != n
        || result["terminal_openings"] != "verified"
        || result["cast_proofs_verified"] != false
        || result["shuffle_proofs_verified"] != false
    {
        return Err("unexpected terminal result".into());
    }
    let (user, system, rss) = if cfg!(target_os = "macos") {
        let l = raw
            .lines()
            .find(|l| l.contains(" real ") && l.contains(" user "))
            .ok_or("missing BSD time")?;
        let fields: Vec<_> = l.split_whitespace().collect();
        if fields.len() != 6 || fields[5] != "sys" {
            return Err("invalid BSD time line".into());
        }
        let rss = raw
            .lines()
            .find(|l| l.contains("maximum resident set size"))
            .and_then(|l| l.split_whitespace().next())
            .ok_or("missing macOS peak RSS")?
            .parse::<u64>()?;
        (fields[2].parse::<f64>()?, fields[4].parse::<f64>()?, rss)
    } else {
        let metric = |key: &str| {
            raw.lines()
                .find_map(|l| l.trim().strip_prefix(key))
                .map(str::trim)
                .ok_or("missing GNU time metric")
        };
        (
            metric("User time (seconds):")?.parse::<f64>()?,
            metric("System time (seconds):")?.parse::<f64>()?,
            metric("Maximum resident set size (kbytes):")?.parse::<u64>()? * 1024,
        )
    };
    let public_time: Vec<_> = raw
        .lines()
        .filter(|l| !l.contains("Command being timed"))
        .collect();
    Ok(
        json!({"scope":argv[0],"ballots":n,"command":visible,"wall_s":wall,"user_s":user,"system_s":system,"rss_bytes":rss,"os_time_output":public_time,
        "runtime":"Rust release, sequential native transport","output":result}),
    )
}
fn run() -> Result<()> {
    let mut args = env::args().skip(1);
    let binary = fs::canonicalize(args.next().ok_or("supply native binary")?)?;
    let out = PathBuf::from(args.next().ok_or("supply new results directory")?);
    let mut sizes: Vec<u32> = args
        .map(|n| n.parse())
        .collect::<std::result::Result<_, _>>()?;
    if sizes.is_empty() {
        sizes = vec![1000, 100000]
    }
    if sizes.iter().copied().collect::<BTreeSet<_>>().len() != sizes.len()
        || sizes.iter().any(|n| !(1..=100000).contains(n))
    {
        return Err("invalid benchmark sizes".into());
    }
    fs::create_dir(&out)?;
    for n in sizes {
        let work = tempfile::Builder::new()
            .prefix("private-")
            .tempdir_in(&out)?;
        let archive = work.path().join("terminal.pqmx");
        let demo = vec![
            "demo".into(),
            "-n".into(),
            n.to_string(),
            "-kem".into(),
            "mlkem1024".into(),
            "-quorum".into(),
            "12".into(),
            "-tmp".into(),
            work.path().display().to_string(),
            "-out".into(),
            archive.display().to_string(),
        ];
        let mut shown = demo.clone();
        shown[8] = "$SCRATCH".into();
        shown[10] = "$SCRATCH/terminal.pqmx".into();
        let mut produced = timed(&binary, &demo, &shown, n)?;
        let root = produced["output"]["terminal_root"]
            .as_str()
            .ok_or("missing root")?
            .to_owned();
        let verify = vec![
            "verify".into(),
            "-in".into(),
            archive.display().to_string(),
            "-root".into(),
            root.clone(),
        ];
        let mut shown = verify.clone();
        shown[2] = "$SCRATCH/terminal.pqmx".into();
        let mut checked = timed(&binary, &verify, &shown, n)?;
        let size = fs::metadata(&archive)?.len();
        if checked["output"]["terminal_root"] != root || size != 335 + 5240 * u64::from(n) {
            return Err("archive size or producer-issued replay pin mismatch".into());
        }
        for data in [&mut produced, &mut checked] {
            data["archive_bytes"] = json!(size);
            let role = data["scope"].as_str().ok_or("missing scope")?;
            let f = out.join(format!("rust-{role}-{n}.json"));
            let mut writer = fs::File::create_new(&f)?;
            serde_json::to_writer_pretty(&mut writer, &data)?;
            io::Write::write_all(&mut writer, b"\n")?;
            println!("{}", f.display());
        }
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1)
    }
}
