use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::json;
use std::{
    collections::HashMap,
    io::{self, Write},
    mem::MaybeUninit,
    os::unix::process::CommandExt,
    path::Path,
    process::Command,
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};
use tempfile::NamedTempFile;

const INTERVAL: Duration = Duration::from_millis(200);
const MIB: u64 = 1 << 20;

struct Process {
    pid: i32,
    parent: i32,
    kib: u64,
}

fn process_listing(output: &str) -> Result<Vec<Process>> {
    output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut words = line.split_whitespace();
            let pid = words.next().context("missing pid")?.parse()?;
            let parent = words.next().context("missing parent pid")?.parse()?;
            let kib = words.next().context("missing resident size")?.parse()?;
            ensure!(words.next().is_none(), "unexpected ps column");
            Ok(Process { pid, parent, kib })
        })
        .collect()
}

fn descendants(table: &[Process], root: i32) -> Vec<&Process> {
    let mut children = HashMap::<i32, Vec<&Process>>::new();
    for entry in table {
        children.entry(entry.parent).or_default().push(entry);
    }
    let mut branch = Vec::new();
    // A just-reaped command can have disappeared before the final survey.
    if let Some(first) = table.iter().find(|proc| proc.pid == root) {
        branch.push(first);
    }
    let mut next = 0;
    while next < branch.len() {
        let pid = branch[next].pid;
        if let Some(direct) = children.remove(&pid) {
            branch.extend(direct);
        }
        next += 1;
    }
    branch
}

#[cfg(target_os = "macos")]
fn darwin_footprint(pid: i32) -> Option<(u64, u64)> {
    let mut data = MaybeUninit::<libc::rusage_info_v4>::uninit();
    // XNU's proc_pid_rusage receives the address of a buffer for the requested flavor.
    // Both the struct and flavor constant below come from the same libc bindings.
    let result =
        unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, data.as_mut_ptr().cast()) };
    if result != 0 {
        return None;
    }
    let data = unsafe { data.assume_init() };
    Some((data.ri_phys_footprint, data.ri_lifetime_max_phys_footprint))
}

#[derive(Default)]
struct Samples {
    rss_peak: u64,
    footprint_peak: u64,
    lifetime: HashMap<i32, u64>,
    count: usize,
    stopped_for_memory: bool,
    errors: Vec<String>,
}

impl Samples {
    fn survey(&mut self, root: i32) -> Result<u64> {
        let output = Command::new("/bin/ps")
            .args(["-axo", "pid=,ppid=,rss="])
            .output()?;
        ensure!(output.status.success(), "ps failed with {}", output.status);
        let table = process_listing(std::str::from_utf8(&output.stdout)?)?;
        let tree = descendants(&table, root);
        let rss = tree.iter().map(|proc| proc.kib * 1024).sum();
        self.rss_peak = self.rss_peak.max(rss);
        self.count += 1;
        #[cfg(target_os = "macos")]
        {
            let mut physical = 0;
            for proc in tree {
                if let Some((now, max)) = darwin_footprint(proc.pid) {
                    physical += now;
                    let high = self.lifetime.entry(proc.pid).or_default();
                    *high = (*high).max(max);
                }
            }
            self.footprint_peak = self.footprint_peak.max(physical);
            return Ok(rss.max(physical));
        }
        #[cfg(not(target_os = "macos"))]
        Ok(rss)
    }
}

fn kill_group(root: i32) -> io::Result<()> {
    // The child is the leader of a fresh process group. A negative pid addresses
    // only that group. If it already completed, there is nothing left to kill.
    let status = unsafe { libc::kill(-root, libc::SIGKILL) };
    if status == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(err)
    }
}

fn sample(root: i32, limit: u64, stop: Receiver<()>) -> Samples {
    let mut state = Samples::default();
    loop {
        let stop_group = match state.survey(root) {
            Ok(usage) if usage > limit => {
                state.stopped_for_memory = true;
                true
            }
            Ok(_) => false,
            Err(error) => {
                state.errors.push(format!("{error:#}"));
                true
            }
        };
        if stop_group {
            if let Err(error) = kill_group(root) {
                state.errors.push(error.to_string());
            }
            break;
        }
        match stop.recv_timeout(INTERVAL) {
            Err(RecvTimeoutError::Timeout) => continue,
            Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    state
}

fn wait4(pid: i32) -> Result<(i32, libc::rusage)> {
    loop {
        let mut status = 0;
        let mut usage = MaybeUninit::<libc::rusage>::uninit();
        // This process owns the child and is its sole waiter. wait4 fills usage on success.
        let got = unsafe { libc::wait4(pid, &mut status, 0, usage.as_mut_ptr()) };
        if got == pid {
            let code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else if libc::WIFSIGNALED(status) {
                -libc::WTERMSIG(status)
            } else {
                bail!("unexpected child wait status {status}");
            };
            return Ok((code, unsafe { usage.assume_init() }));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err.into());
        }
    }
}

fn rounded(seconds: f64) -> f64 {
    (seconds * 1000.).round() / 1000.
}

fn seconds(value: libc::timeval) -> f64 {
    rounded(value.tv_sec as f64 + value.tv_usec as f64 / 1_000_000.)
}

pub fn run(args: &[String]) -> Result<i32> {
    let (limit_mib, rest) = match args {
        [option, value, rest @ ..] if option == "--rss-limit-mib" => (value.parse::<u64>()?, rest),
        _ => (7168, args),
    };
    let [file, program, arguments @ ..] = rest else {
        bail!(crate::USAGE)
    };
    let limit = limit_mib.checked_mul(MIB).context("invalid memory limit")?;
    ensure!(limit > 0, "memory limit must be positive");
    let report_path = Path::new(file);
    ensure!(!report_path.exists(), "report already exists");
    let parent = report_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut report_file =
        NamedTempFile::new_in(parent).context("create temporary measure report")?;

    let start = Instant::now();
    let child = Command::new(program)
        .args(arguments)
        .process_group(0)
        .spawn()
        .with_context(|| format!("run {program}"))?;
    let pid = i32::try_from(child.id())?;
    let (send, recv) = mpsc::channel();
    let sampler = match thread::Builder::new()
        .name("memory-sampler".into())
        .spawn(move || sample(pid, limit, recv))
    {
        Ok(handle) => handle,
        Err(err) => {
            kill_group(pid)?;
            wait4(pid)?;
            return Err(err.into());
        }
    };
    let result = wait4(pid);
    let wall = start.elapsed();
    let _ = send.send(());
    let data = sampler
        .join()
        .map_err(|_| anyhow!("memory-sampling thread failed"))?;
    let (code, usage) = result?;
    let maxrss = usage.ru_maxrss as u64 * if cfg!(target_os = "macos") { 1 } else { 1024 };
    let mut peaks: Vec<u64> = data.lifetime.into_values().collect();
    peaks.sort_unstable_by(|a, b| b.cmp(a));
    let report = json!({
        "command": &rest[1..],
        "exit": code, "wall_seconds": rounded(wall.as_secs_f64()),
        "wait4_user_seconds": seconds(usage.ru_utime), "wait4_system_seconds": seconds(usage.ru_stime),
        "wait4_maxrss_bytes": maxrss, "sampled_process_tree_peak_rss_bytes": data.rss_peak,
        "rss_samples": data.count, "sleep_between_samples_seconds": INTERVAL.as_secs_f64(),
        "limit_mib": limit_mib, "sampled_darwin_tree_phys_footprint_bytes": cfg!(target_os="macos").then_some(data.footprint_peak),
        "darwin_per_process_lifetime_peak_bytes": peaks, "sampling_errors": &data.errors,
        "stopped_for_memory": data.stopped_for_memory,
    });
    serde_json::to_writer_pretty(&mut report_file, &report)?;
    writeln!(report_file)?;
    report_file.persist_noclobber(report_path)?;
    println!("{report}");
    ensure!(
        data.errors.is_empty(),
        "resource sampling failed; see report"
    );
    ensure!(
        !data.stopped_for_memory || code != 0,
        "sampled memory limit was exceeded"
    );
    Ok(if code < 0 { 128 - code } else { code })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_tree_excludes_unrelated_processes() {
        let table =
            process_listing("1 0 15\n8 1 500\n10 8 20\n9 8 30\n11 1 900\n12 9 100\n").unwrap();
        let mut descendants: Vec<_> = descendants(&table, 8).iter().map(|proc| proc.pid).collect();
        descendants.sort_unstable();
        assert_eq!(descendants, [8, 9, 10, 12]);
    }

    #[test]
    #[ignore = "child process used by the memory guard check"]
    fn allocate_until_collector_stops_the_child() {
        let mut buffer = vec![0_u8; 12 * 1024 * 1024];
        for page in buffer.chunks_mut(4096) {
            page[0] = 1;
        }
        std::hint::black_box(&buffer);
        thread::sleep(Duration::from_secs(4));
        std::hint::black_box(buffer);
    }

    #[test]
    fn guard_terminates_a_memory_limit_violation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("guard.json");
        let args = [
            "--rss-limit-mib".into(),
            "4".into(),
            path.to_str().unwrap().into(),
            std::env::current_exe().unwrap().to_str().unwrap().into(),
            "--ignored".into(),
            "--exact".into(),
            "measure::tests::allocate_until_collector_stops_the_child".into(),
        ];
        assert_eq!(run(&args).unwrap(), 128 + libc::SIGKILL);
        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(report["exit"], -libc::SIGKILL);
        assert_eq!(report["stopped_for_memory"], true);
        assert!(
            report["sampled_process_tree_peak_rss_bytes"]
                .as_u64()
                .unwrap()
                > 4 * MIB
                || report["sampled_darwin_tree_phys_footprint_bytes"]
                    .as_u64()
                    .unwrap_or(0)
                    > 4 * MIB
        );
    }

    #[test]
    fn early_child_exit_preserves_status_and_existing_report() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("measured.json");
        let args = [path.to_str().unwrap().into(), "/usr/bin/false".into()];
        assert_eq!(run(&args).unwrap(), 1);
        let original = std::fs::read(&path).unwrap();
        let report: serde_json::Value = serde_json::from_slice(&original).unwrap();
        assert_eq!(report["exit"], 1);
        assert_eq!(report["stopped_for_memory"], false);
        assert!(run(&args).is_err());
        assert_eq!(std::fs::read(path).unwrap(), original);
    }
}
