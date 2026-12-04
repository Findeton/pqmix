#![no_main]
use risc0_zkvm::guest::env;

risc0_zkvm::guest::entry!(main);

fn main() {
    let mut size = [0u8; 4];
    env::read_slice(&mut size);
    let size = u32::from_le_bytes(size) as usize;
    assert!(size <= 64 * 1024);
    let mut witness = vec![0u8; size];
    env::read_slice(&mut witness);
    let statement = pqmix_relation::evaluate(&witness).expect("invalid relation witness");
    env::commit_slice(&statement);
}
