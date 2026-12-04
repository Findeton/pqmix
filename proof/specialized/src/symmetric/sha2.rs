use crate::circuit::{Bit, Byte, Circuit};
type Word = [Bit; 64];
type State = [Word; 8];

// FIPS 180-4, sections 4.2.3, 5.3.4 and 6.5.
const IV: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];
const K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

fn word(c: &mut Circuit, v: u64) -> Word {
    std::array::from_fn(|i| c.constant(v >> i & 1 != 0))
}
fn initial(c: &mut Circuit) -> State {
    IV.map(|v| word(c, v))
}

// x ^ ((x ^ y) & (x ^ z)) computes the majority with one nonlinear gate.
fn majority(c: &mut Circuit, x: Bit, z: Bit, x_xor_y: Bit) -> Bit {
    let q = c.xor(x, z);
    let m = c.and(x_xor_y, q);
    c.xor(x, m)
}
fn add(c: &mut Circuit, a: &Word, b: &Word) -> Word {
    let mut carry = c.constant(false);
    std::array::from_fn(|i| {
        let p = c.xor(a[i], b[i]);
        let sum = c.xor(p, carry);
        if i < 63 {
            carry = majority(c, a[i], carry, p);
        }
        sum
    })
}
fn carry_save(c: &mut Circuit, a: &Word, b: &Word, d: &Word) -> (Word, Word) {
    let mut carries = [c.constant(false); 64];
    let sum = std::array::from_fn(|i| {
        let p = c.xor(a[i], b[i]);
        if i < 63 {
            carries[i + 1] = majority(c, a[i], d[i], p);
        }
        c.xor(p, d[i])
    });
    (sum, carries)
}
fn sum_words(c: &mut Circuit, a: Word, b: Word, others: &[Word]) -> Word {
    let (mut left, mut right) = (a, b);
    for item in others {
        (left, right) = carry_save(c, &left, &right, item);
    }
    add(c, &left, &right)
}
fn sigma(c: &mut Circuit, w: &Word, a: usize, b: usize, last: usize, last_is_shift: bool) -> Word {
    let zero = c.constant(false);
    std::array::from_fn(|i| {
        let third = if last_is_shift && i + last >= 64 {
            zero
        } else {
            w[(i + last) % 64]
        };
        let t = c.xor(w[(i + a) % 64], w[(i + b) % 64]);
        c.xor(t, third)
    })
}
fn compress(c: &mut Circuit, state: State, block: &[Byte]) -> State {
    debug_assert_eq!(block.len(), 128);
    let mut w = [[c.constant(false); 64]; 16];
    for (i, slot) in w.iter_mut().enumerate() {
        *slot = std::array::from_fn(|j| block[8 * i + 7 - j / 8][j % 8]);
    }
    let mut lane = state;
    for (t, constant) in K.into_iter().enumerate() {
        let i = t % 16;
        if t >= 16 {
            let s0 = sigma(c, &w[(t - 15) % 16], 1, 8, 7, true);
            let s1 = sigma(c, &w[(t - 2) % 16], 19, 61, 6, true);
            w[i] = sum_words(c, w[i], w[(t - 7) % 16], &[s0, s1]);
        }
        let [a, b, d2, d, e, f, g, h] = lane;
        let ch: Word = std::array::from_fn(|i| {
            let fg = c.xor(f[i], g[i]);
            let ef = c.and(e[i], fg);
            c.xor(g[i], ef)
        });
        let maj: Word = std::array::from_fn(|i| {
            let p = c.xor(a[i], b[i]);
            majority(c, a[i], d2[i], p)
        });
        let s0 = sigma(c, &a, 28, 34, 39, false);
        let s1 = sigma(c, &e, 14, 18, 41, false);
        let k = word(c, constant);
        let t1 = sum_words(c, h, s1, &[ch, k, w[i]]);
        let next_a = sum_words(c, t1, s0, &[maj]);
        let next_e = add(c, &d, &t1);
        lane = [next_a, a, b, d2, next_e, e, f, g];
    }
    std::array::from_fn(|i| add(c, &state[i], &lane[i]))
}
fn finish(c: &mut Circuit, mut state: State, absorbed: usize, message: &[Byte]) -> [Byte; 48] {
    let mut blocks = message.chunks_exact(128);
    for block in &mut blocks {
        state = compress(c, state, block);
    }
    let tail = blocks.remainder();
    let mut padded = tail.to_vec();
    padded.push(c.byte(0x80));
    let width = if padded.len() <= 112 { 112 } else { 240 };
    padded.resize(width, c.byte(0));
    let bits = ((absorbed as u128) + (message.len() as u128)) * 8;
    padded.extend(c.bytes(&bits.to_be_bytes()));
    for block in padded.chunks_exact(128) {
        state = compress(c, state, block);
    }
    std::array::from_fn(|i| std::array::from_fn(|j| state[i / 8][8 * (7 - i % 8) + j]))
}
pub fn sha384(c: &mut Circuit, message: &[Byte]) -> [Byte; 48] {
    let state = initial(c);
    finish(c, state, 0, message)
}

// Cache both keyed prefix states. HKDF expansion reuses them for all blocks.
struct HmacPads {
    inner: State,
    outer: State,
}
impl HmacPads {
    fn new(c: &mut Circuit, key: &[Byte]) -> Self {
        let short;
        let key = if key.len() > 128 {
            short = sha384(c, key);
            &short[..]
        } else {
            key
        };
        let mut ipad = [c.byte(0x36); 128];
        let mut opad = [c.byte(0x5c); 128];
        for (i, b) in key.iter().enumerate() {
            for (j, wire) in b.iter().copied().enumerate() {
                ipad[i][j] = c.xor(ipad[i][j], wire);
                opad[i][j] = c.xor(opad[i][j], wire);
            }
        }
        let start = initial(c);
        Self {
            inner: compress(c, start, &ipad),
            outer: compress(c, start, &opad),
        }
    }
    fn mac(&self, c: &mut Circuit, data: &[Byte]) -> [Byte; 48] {
        let inner = finish(c, self.inner, 128, data);
        finish(c, self.outer, 128, &inner)
    }
}
pub fn hmac_sha384(c: &mut Circuit, key: &[Byte], message: &[Byte]) -> [Byte; 48] {
    HmacPads::new(c, key).mac(c, message)
}
pub fn hkdf_extract_sha384(c: &mut Circuit, salt: &[Byte], ikm: &[Byte]) -> [Byte; 48] {
    hmac_sha384(c, salt, ikm)
}
pub fn hkdf_expand_sha384(
    c: &mut Circuit,
    prk: &[Byte],
    info: &[Byte],
    length: usize,
) -> Vec<Byte> {
    assert!(length <= 255 * 48, "RFC 5869 expansion length");
    if length == 0 {
        return Vec::new();
    }
    let h = HmacPads::new(c, prk);
    let mut out = Vec::with_capacity(length);
    let mut previous = Vec::new();
    for counter in 1..=length.div_ceil(48) {
        let mut block = previous;
        block.extend_from_slice(info);
        block.push(c.byte(counter as u8));
        previous = h.mac(c, &block).to_vec();
        out.extend_from_slice(&previous[..(length - out.len()).min(48)]);
    }
    out
}
