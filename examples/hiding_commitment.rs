use pqmix_ppat::pq_commitment::{COMMITMENT_BYTES, Commitment};
use std::{
    fs::File,
    io::{self, BufReader, Read},
    time::Instant,
};
fn main() -> io::Result<()> {
    let count: u32 = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "1000".to_string())
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "expected commitment count"))?;
    let mut rng = BufReader::new(File::open("/dev/urandom")?);
    let mut election = [0; 32];
    rng.read_exact(&mut election)?;
    let start = Instant::now();
    for slot in 0..count {
        let v = (slot % 3 + 1) as u8;
        let (c, o) = Commitment::create(&election, slot, v, &mut rng)?;
        let decoded = Commitment::from_bytes(&c.to_bytes())?;
        if !decoded.verifies(&election, slot, v, &o) {
            return Err(io::Error::other("commitment check failed"));
        }
    }
    println!(
        "commitments={count} public_bytes={} elapsed_s={:.6}",
        u64::from(count) * COMMITMENT_BYTES as u64,
        start.elapsed().as_secs_f64()
    );
    Ok(())
}
