//! Measure entropy and producer phases without changing any cryptographic operation.
use pqmix_ppat::{MAX_BALLOTS, run_synthetic_with_entropy};
use std::{
    fs::{self, File},
    io::{self, BufReader, Read, Write},
    time::{Duration, Instant},
};

struct Count<R> {
    inner: R,
    bytes: u64,
}
impl<R: Read> Read for Count<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }
}

// Linux exposes per-thread scheduled CPU time in nanoseconds as the first
// schedstat field. Other Unix hosts can still measure elapsed time and entropy.
fn thread_cpu_time() -> Option<Duration> {
    let stat = fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    Some(Duration::from_nanos(
        stat.split_whitespace().next()?.parse().ok()?,
    ))
}

// These public byte boundaries correspond to the last verified record in each
// phase. Consume the archive as a sink so this example does not allocate it.
struct Phases {
    ends: [usize; 6],
    next: usize,
    written: usize,
    start: Instant,
    cpu_start: Option<Duration>,
}
impl Phases {
    fn new(n: usize) -> Self {
        let m = n.next_power_of_two().max(2);
        let casts = 141 + n * 288 + (m - n) * 160;
        let stage = 384 * (m / 2) * (2 * m.ilog2() as usize - 1);
        let end = casts + 3 * stage;
        Self {
            ends: [
                141,
                casts,
                casts + stage,
                casts + 2 * stage,
                end,
                end + 49 * m,
            ],
            next: 0,
            written: 0,
            start: Instant::now(),
            cpu_start: thread_cpu_time(),
        }
    }
}
impl Write for Phases {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        const NAMES: [&str; 6] = [
            "setup", "casts", "mixer_0", "mixer_1", "mixer_2", "openings",
        ];
        self.written += buf.len();
        if self
            .ends
            .get(self.next)
            .is_some_and(|&end| self.written >= end)
        {
            if self.written != self.ends[self.next] {
                return Err(io::Error::other("archive phase boundary changed"));
            }
            let now = Instant::now();
            let cpu_now = thread_cpu_time();
            let cpu = self
                .cpu_start
                .zip(cpu_now)
                .and_then(|(start, end)| end.checked_sub(start))
                .map(|elapsed| format!("{:.6}", elapsed.as_secs_f64()))
                .unwrap_or_else(|| "unavailable".to_owned());
            println!(
                "phase={} wall_s={:.6} cpu_s={cpu}",
                NAMES[self.next],
                now.duration_since(self.start).as_secs_f64()
            );
            self.next += 1;
            self.start = now;
            self.cpu_start = cpu_now;
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn main() -> io::Result<()> {
    let n: usize = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "32".to_string())
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "expected a ballot count"))?;
    if !(1..=MAX_BALLOTS).contains(&n) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported ballot count",
        ));
    }
    let votes = (0..n).map(|i| (i % 3 + 1) as u8).collect::<Vec<_>>();
    let mut rng = Count {
        inner: BufReader::new(File::open("/dev/urandom")?),
        bytes: 0,
    };
    let mut phases = Phases::new(n);
    let (_, tally) = run_synthetic_with_entropy(&votes, 3, &mut phases, &mut rng)?;
    if phases.next != phases.ends.len() {
        return Err(io::Error::other("incomplete phase profile"));
    }
    println!(
        "ballots={n} secret_stream_bytes={} archive_bytes={} tally={:?}",
        rng.bytes, phases.written, tally.counts
    );
    Ok(())
}
