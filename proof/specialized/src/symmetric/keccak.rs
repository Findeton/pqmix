use crate::circuit::{Bit, Byte, Circuit};

type Lane = [Bit; 64];
type State = [Lane; 25];

// FIPS 202, sections 3.2 and 3.3. Array position is x + 5*y.
const ROTATION: [usize; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

fn permute(c: &mut Circuit, a: &mut State) {
    let zero = c.constant(false);
    for rc in RC {
        let parity: [Lane; 5] = std::array::from_fn(|x| {
            std::array::from_fn(|z| (1..5).fold(a[x][z], |p, y| c.xor(p, a[x + 5 * y][z])))
        });
        let mut b = [[zero; 64]; 25];
        for x in 0..5 {
            let d: Lane = std::array::from_fn(|z| {
                c.xor(parity[(x + 4) % 5][z], parity[(x + 1) % 5][(z + 63) % 64])
            });
            for y in 0..5 {
                let src = x + 5 * y;
                let dst = y + 5 * ((2 * x + 3 * y) % 5);
                for (z, &delta) in d.iter().enumerate() {
                    b[dst][(z + ROTATION[src]) % 64] = c.xor(a[src][z], delta);
                }
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = std::array::from_fn(|z| {
                    let inverted = c.not(b[(x + 1) % 5 + 5 * y][z]);
                    let product = c.and(inverted, b[(x + 2) % 5 + 5 * y][z]);
                    c.xor(b[x + 5 * y][z], product)
                });
            }
        }
        for z in 0..64 {
            if rc >> z & 1 != 0 {
                a[0][z] = c.not(a[0][z]);
            }
        }
    }
}

fn absorb_byte(c: &mut Circuit, state: &mut State, i: usize, byte: Byte) {
    let lane = &mut state[i / 8];
    for (j, bit) in byte.into_iter().enumerate() {
        let pos = (i % 8) * 8 + j;
        lane[pos] = c.xor(lane[pos], bit);
    }
}

fn sponge(c: &mut Circuit, message: &[Byte], rate: usize, suffix: u8, length: usize) -> Vec<Byte> {
    let mut state = [[c.constant(false); 64]; 25];
    let mut blocks = message.chunks_exact(rate);
    for block in &mut blocks {
        for (i, &byte) in block.iter().enumerate() {
            absorb_byte(c, &mut state, i, byte);
        }
        permute(c, &mut state);
    }
    let last = blocks.remainder();
    for (i, &byte) in last.iter().enumerate() {
        absorb_byte(c, &mut state, i, byte);
    }
    let suffix = c.byte(suffix);
    absorb_byte(c, &mut state, last.len(), suffix);
    let final_bit = c.byte(0x80);
    absorb_byte(c, &mut state, rate - 1, final_bit);
    permute(c, &mut state);
    let mut out = Vec::with_capacity(length);
    while out.len() < length {
        for i in 0..rate.min(length - out.len()) {
            out.push(std::array::from_fn(|j| state[i / 8][(i % 8) * 8 + j]));
        }
        if out.len() < length {
            permute(c, &mut state);
        }
    }
    out
}

pub fn sha3_256(c: &mut Circuit, message: &[Byte]) -> [Byte; 32] {
    sponge(c, message, 136, 0x06, 32).try_into().unwrap()
}
pub fn sha3_512(c: &mut Circuit, message: &[Byte]) -> [Byte; 64] {
    sponge(c, message, 72, 0x06, 64).try_into().unwrap()
}
pub fn shake128(c: &mut Circuit, message: &[Byte], length: usize) -> Vec<Byte> {
    sponge(c, message, 168, 0x1f, length)
}
pub fn shake256(c: &mut Circuit, message: &[Byte], length: usize) -> Vec<Byte> {
    sponge(c, message, 136, 0x1f, length)
}
