use crate::circuit::{Bit, Byte, Circuit};

type F4 = [Bit; 2];
type F16 = [F4; 2];
type Block = [Byte; 16];
type Polynomial = [Bit; 128];

// AES S-box inversion over a quadratic tower, followed by the FIPS 197
// affine map. Choose u²+u=1, s²+s=u, t²+t=u*s in the AES polynomial basis.
// The least roots in byte order are u=0xbc, s=0x5c, t=0xf2.
// The tower basis is (1,u,s,u*s,t,u*t,s*t,u*s*t). The columns below
// change into this basis and combine the inverse map with the affine map.
const INTO_TOWER: [u8; 8] = [0x01, 0x45, 0x60, 0x6a, 0x53, 0x93, 0x5d, 0xc8];
const FROM_TOWER_AFFINE: [u8; 8] = [0x1f, 0x19, 0xb2, 0x9d, 0x64, 0xef, 0x93, 0x81];

fn linear(c: &mut Circuit, input: Byte, columns: &[u8; 8]) -> Byte {
    std::array::from_fn(|i| {
        let mut bit = c.constant(false);
        for (j, column) in columns.iter().enumerate() {
            if column & (1 << i) != 0 {
                bit = c.xor(bit, input[j]);
            }
        }
        bit
    })
}
fn xor4(c: &mut Circuit, a: F4, b: F4) -> F4 {
    [c.xor(a[0], b[0]), c.xor(a[1], b[1])]
}
fn square4(c: &mut Circuit, a: F4) -> F4 {
    [c.xor(a[0], a[1]), a[1]]
}
fn times_u(c: &mut Circuit, a: F4) -> F4 {
    [a[1], c.xor(a[0], a[1])]
}
fn mul4(c: &mut Circuit, a: F4, b: F4) -> F4 {
    let p = c.and(a[0], b[0]);
    let q = c.and(a[1], b[1]);
    let ax = c.xor(a[0], a[1]);
    let bx = c.xor(b[0], b[1]);
    let r = c.and(ax, bx);
    [c.xor(p, q), c.xor(r, p)]
}
fn xor16(c: &mut Circuit, a: F16, b: F16) -> F16 {
    [xor4(c, a[0], b[0]), xor4(c, a[1], b[1])]
}
fn square16(c: &mut Circuit, a: F16) -> F16 {
    let low = square4(c, a[0]);
    let high = square4(c, a[1]);
    let reduced = times_u(c, high);
    [xor4(c, low, reduced), high]
}
fn times_us(c: &mut Circuit, a: F16) -> F16 {
    let h = times_u(c, a[1]);
    let sum = xor4(c, a[0], a[1]);
    [times_u(c, h), times_u(c, sum)]
}
fn mul16(c: &mut Circuit, a: F16, b: F16) -> F16 {
    let p = mul4(c, a[0], b[0]);
    let q = mul4(c, a[1], b[1]);
    let ax = xor4(c, a[0], a[1]);
    let bx = xor4(c, b[0], b[1]);
    let r = mul4(c, ax, bx);
    let reduced = times_u(c, q);
    [xor4(c, p, reduced), xor4(c, r, p)]
}
fn inv16(c: &mut Circuit, a: F16) -> F16 {
    let conjugate = xor4(c, a[0], a[1]);
    let product = mul4(c, a[0], conjugate);
    let high = square4(c, a[1]);
    let reduced = times_u(c, high);
    let norm = xor4(c, product, reduced);
    let inverse = square4(c, norm);
    [mul4(c, conjugate, inverse), mul4(c, a[1], inverse)]
}
fn sub_byte(c: &mut Circuit, a: Byte) -> Byte {
    let wires = linear(c, a, &INTO_TOWER);
    let lo = [[wires[0], wires[1]], [wires[2], wires[3]]];
    let hi = [[wires[4], wires[5]], [wires[6], wires[7]]];
    let conjugate = xor16(c, lo, hi);
    let p = mul16(c, lo, conjugate);
    let h = square16(c, hi);
    let reduced = times_us(c, h);
    let norm = xor16(c, p, reduced);
    let inverse = inv16(c, norm);
    let low = mul16(c, conjugate, inverse);
    let high = mul16(c, hi, inverse);
    let tower = [
        low[0][0], low[0][1], low[1][0], low[1][1], high[0][0], high[0][1], high[1][0], high[1][1],
    ];
    let mut affine = linear(c, tower, &FROM_TOWER_AFFINE);
    for (i, bit) in affine.iter_mut().enumerate() {
        if 0x63 >> i & 1 != 0 {
            *bit = c.not(*bit);
        }
    }
    affine
}
fn xor_byte(c: &mut Circuit, a: Byte, b: Byte) -> Byte {
    std::array::from_fn(|i| c.xor(a[i], b[i]))
}
fn xtime(c: &mut Circuit, a: Byte) -> Byte {
    [
        a[7],
        c.xor(a[0], a[7]),
        a[1],
        c.xor(a[2], a[7]),
        c.xor(a[3], a[7]),
        a[4],
        a[5],
        a[6],
    ]
}
type Schedule = [[Byte; 4]; 60];
fn key_schedule(c: &mut Circuit, key: &[Byte; 32]) -> Schedule {
    let mut words = [[c.byte(0); 4]; 60];
    for (word, bytes) in words.iter_mut().zip(key.chunks_exact(4)) {
        word.copy_from_slice(bytes);
    }
    let mut rcon = 1u8;
    for i in 8..60 {
        let mut temp = words[i - 1];
        match i % 8 {
            0 => {
                temp.rotate_left(1);
                temp = temp.map(|b| sub_byte(c, b));
                let rc = c.byte(rcon);
                temp[0] = xor_byte(c, temp[0], rc);
                rcon = (rcon << 1) ^ if rcon & 0x80 != 0 { 0x1b } else { 0 };
            }
            4 => temp = temp.map(|b| sub_byte(c, b)),
            _ => {}
        }
        words[i] = std::array::from_fn(|j| xor_byte(c, words[i - 8][j], temp[j]));
    }
    words
}
fn aes_block(c: &mut Circuit, keys: &Schedule, input: Block) -> Block {
    let mut state: Block = std::array::from_fn(|i| xor_byte(c, input[i], keys[i / 4][i % 4]));
    for round in 1..=14 {
        let mut next: Block = std::array::from_fn(|i| {
            let row = i % 4;
            let col = i / 4;
            sub_byte(c, state[4 * ((row + col) % 4) + row])
        });
        if round < 14 {
            for col in next.chunks_exact_mut(4) {
                let a: [Byte; 4] = col.try_into().expect("AES column");
                let adjacent: [Byte; 4] =
                    std::array::from_fn(|i| xor_byte(c, a[i], a[(i + 1) % 4]));
                let parity = xor_byte(c, adjacent[0], adjacent[2]);
                for i in 0..4 {
                    let x = xtime(c, adjacent[i]);
                    let t = xor_byte(c, a[i], parity);
                    col[i] = xor_byte(c, t, x);
                }
            }
        }
        state = std::array::from_fn(|i| xor_byte(c, next[i], keys[4 * round + i / 4][i % 4]));
    }
    state
}

// SP 800-38D, section 6.3, numbers polynomial coefficients from the most
// significant bit of the first byte. Karatsuba uses 3^7 AND gates per full
// 128-bit multiplication before the circuit folds constants or equal wires.
fn polynomial(c: &mut Circuit, bytes: &[Byte]) -> Polynomial {
    let zero = c.constant(false);
    std::array::from_fn(|i| bytes.get(i / 8).map_or(zero, |b| b[7 - i % 8]))
}
fn product(c: &mut Circuit, a: &[Bit], b: &[Bit], out: &mut [Bit], scratch: &mut [Bit]) {
    let n = a.len();
    if n == 1 {
        out[0] = c.and(a[0], b[0]);
        out[1] = c.constant(false);
        return;
    }
    let half = n / 2;
    let (ax, scratch) = scratch.split_at_mut(half);
    let (bx, scratch) = scratch.split_at_mut(half);
    let (cross, subscratch) = scratch.split_at_mut(n);
    let (low, high) = out.split_at_mut(n);
    for i in 0..half {
        ax[i] = c.xor(a[i], a[half + i]);
        bx[i] = c.xor(b[i], b[half + i]);
    }
    product(c, &a[..half], &b[..half], low, subscratch);
    product(c, &a[half..], &b[half..], high, subscratch);
    product(c, ax, bx, cross, subscratch);
    for i in 0..n {
        let t = c.xor(low[i], high[i]);
        cross[i] = c.xor(t, cross[i]);
    }
    for (i, &p) in cross.iter().enumerate() {
        out[half + i] = c.xor(out[half + i], p);
    }
}
fn field_product(c: &mut Circuit, a: &Polynomial, b: &Polynomial) -> Polynomial {
    let z = c.constant(false);
    let mut out = [z; 256];
    let mut scratch = [z; 512];
    product(c, a, b, &mut out, &mut scratch);
    for i in (128..255).rev() {
        for power in [0, 1, 2, 7] {
            let j = i - 128 + power;
            out[j] = c.xor(out[j], out[i]);
        }
    }
    std::array::from_fn(|i| out[i])
}
fn ghash(c: &mut Circuit, h: &Block, aad: &[Byte], ciphertext: &[Byte]) -> Block {
    let subkey = polynomial(c, h);
    let mut accumulator = [c.constant(false); 128];
    let lengths = [
        u64::try_from(aad.len())
            .unwrap()
            .checked_mul(8)
            .expect("GCM AAD length"),
        u64::try_from(ciphertext.len())
            .unwrap()
            .checked_mul(8)
            .expect("GCM text length"),
    ];
    let mut encoded = c.bytes(&lengths[0].to_be_bytes());
    encoded.extend(c.bytes(&lengths[1].to_be_bytes()));
    for chunk in aad
        .chunks(16)
        .chain(ciphertext.chunks(16))
        .chain(std::iter::once(encoded.as_slice()))
    {
        let value = polynomial(c, chunk);
        let mixed = std::array::from_fn(|i| c.xor(accumulator[i], value[i]));
        accumulator = field_product(c, &mixed, &subkey);
    }
    std::array::from_fn(|i| std::array::from_fn(|j| accumulator[i * 8 + 7 - j]))
}
fn counter(c: &mut Circuit, nonce: &[Byte; 12], suffix: u32) -> Block {
    let bytes = suffix.to_be_bytes();
    std::array::from_fn(|i| {
        if i < 12 {
            nonce[i]
        } else {
            c.byte(bytes[i - 12])
        }
    })
}
fn gctr(c: &mut Circuit, keys: &Schedule, nonce: &[Byte; 12], input: &[Byte]) -> Vec<Byte> {
    assert!(
        input.len().div_ceil(16) as u128 <= u128::from(u32::MAX - 1),
        "GCM block limit"
    );
    let mut out = Vec::with_capacity(input.len());
    for (i, chunk) in input.chunks(16).enumerate() {
        let j = counter(c, nonce, i as u32 + 2);
        let mask = aes_block(c, keys, j);
        out.extend(
            chunk
                .iter()
                .zip(mask)
                .map(|(&wire, m)| xor_byte(c, wire, m)),
        );
    }
    out
}
fn tag(
    c: &mut Circuit,
    keys: &Schedule,
    nonce: &[Byte; 12],
    aad: &[Byte],
    ciphertext: &[Byte],
) -> Block {
    let zero = [c.byte(0); 16];
    let h = aes_block(c, keys, zero);
    let j = counter(c, nonce, 1);
    let mask = aes_block(c, keys, j);
    let hashed = ghash(c, &h, aad, ciphertext);
    std::array::from_fn(|i| xor_byte(c, hashed[i], mask[i]))
}
pub fn aes256_gcm_encrypt(
    c: &mut Circuit,
    key: &[Byte; 32],
    nonce: &[Byte; 12],
    aad: &[Byte],
    plaintext: &[Byte],
) -> (Vec<Byte>, Block) {
    let keys = key_schedule(c, key);
    let ciphertext = gctr(c, &keys, nonce, plaintext);
    let mac = tag(c, &keys, nonce, aad, &ciphertext);
    (ciphertext, mac)
}
/// Return candidate plaintext and the independently calculated tag. The caller
/// must constrain that tag to the full tag in the authenticated record.
pub fn aes256_gcm_decrypt_detached(
    c: &mut Circuit,
    key: &[Byte; 32],
    nonce: &[Byte; 12],
    aad: &[Byte],
    ciphertext: &[Byte],
) -> (Vec<Byte>, Block) {
    let keys = key_schedule(c, key);
    let mac = tag(c, &keys, nonce, aad, ciphertext);
    let plaintext = gctr(c, &keys, nonce, ciphertext);
    (plaintext, mac)
}
/// The enclosing relation must require the returned validity wire to be true.
pub fn aes256_gcm_open(
    c: &mut Circuit,
    key: &[Byte; 32],
    nonce: &[Byte; 12],
    aad: &[Byte],
    ciphertext: &[Byte],
    expected: &[Byte; 16],
) -> (Vec<Byte>, Bit) {
    let (text, mac) = aes256_gcm_decrypt_detached(c, key, nonce, aad, ciphertext);
    let mut valid = c.constant(true);
    for (a, b) in mac.iter().flatten().zip(expected.iter().flatten()) {
        let difference = c.xor(*a, *b);
        let same = c.not(difference);
        valid = c.and(valid, same);
    }
    (text, valid)
}

#[cfg(test)]
mod field_checks {
    use super::*;
    fn aes_product(mut a: u8, mut b: u8) -> u8 {
        let mut z = 0;
        for _ in 0..8 {
            if b & 1 != 0 {
                z ^= a;
            }
            a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
            b >>= 1;
        }
        z
    }
    #[test]
    fn tower_substitution_exhausts_aes_field_and_has_fixed_shape() {
        let mut wanted = None;
        for x in 0u8..=255 {
            let mut c = Circuit::new();
            let input = c.input_byte(x);
            let output = sub_byte(&mut c, input);
            let mut inverse = 1;
            for _ in 0..254 {
                inverse = aes_product(inverse, x);
            }
            let expected = inverse
                ^ inverse.rotate_left(1)
                ^ inverse.rotate_left(2)
                ^ inverse.rotate_left(3)
                ^ inverse.rotate_left(4)
                ^ 0x63;
            assert_eq!(c.reveal_byte(output), expected);
            let counts = c.counts();
            assert_eq!(counts.ands, 36);
            assert_eq!(counts, *wanted.get_or_insert(counts));
        }
    }
    #[test]
    fn gcm_counter_encodes_the_full_big_endian_suffix() {
        let mut c = Circuit::new();
        let nonce = [c.byte(0x91); 12];
        let result = counter(&mut c, &nonce, 0x01020304).map(|b| c.reveal_byte(b));
        assert_eq!(&result[12..], &[1, 2, 3, 4]);
    }
}
