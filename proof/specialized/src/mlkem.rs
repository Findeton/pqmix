//! ML-KEM-1024 deterministic encapsulation, FIPS 203 Algorithms 7–12, 14 and 17.
//! Only the public registered key is expanded natively. Every function of the
//! private 32-byte encapsulation input is computed by Boolean gates.
use crate::circuit::{Bit, Byte, Circuit};
use crate::symmetric::{sha3_512, shake256};
use sha3::digest::{Digest, ExtendableOutput, Update, XofReader};
use sha3::{Sha3_256, Shake128};

const Q: u16 = 3329;
const K: usize = 4;
const N: usize = 256;
const EK_BYTES: usize = 1568;
type Coeff = [Bit; 12];
type PublicPoly = [u16; N];

pub struct PublicKey {
    t_hat: [PublicPoly; K],
    // Row-major transpose: element (i,j) uses SHAKE128(rho || i || j).
    a_transpose: Vec<PublicPoly>,
    h_ek: [u8; 32],
}

fn sample_ntt(rho: &[u8], i: u8, j: u8) -> PublicPoly {
    let mut xof = Shake128::default();
    xof.update(rho);
    xof.update(&[i, j]);
    let mut reader = xof.finalize_xof();
    let mut poly = [0; N];
    let mut used = 0;
    // 168 is both the SHAKE128 byte rate and a multiple of the 3-byte sample.
    let mut block = [0; 168];
    while used < N {
        reader.read(&mut block);
        for bytes in block.chunks_exact(3) {
            let lo = u16::from(bytes[0]) | (u16::from(bytes[1] & 15) << 8);
            let hi = u16::from(bytes[1] >> 4) | (u16::from(bytes[2]) << 4);
            for x in [lo, hi] {
                if x < Q {
                    poly[used] = x;
                    used += 1;
                    if used == N {
                        return poly;
                    }
                }
            }
        }
    }
    poly
}

impl PublicKey {
    pub fn expand(ek: &[u8]) -> Result<Self, &'static str> {
        if ek.len() != EK_BYTES {
            return Err("incorrect ML-KEM-1024 public key length");
        }
        let mut t_hat = [[0; N]; K];
        for (poly, encoded) in t_hat.iter_mut().zip(ek[..1536].chunks_exact(384)) {
            for (pair, b) in poly.chunks_exact_mut(2).zip(encoded.chunks_exact(3)) {
                pair[0] = u16::from(b[0]) | (u16::from(b[1] & 15) << 8);
                pair[1] = u16::from(b[1] >> 4) | (u16::from(b[2]) << 4);
                if pair[0] >= Q || pair[1] >= Q {
                    return Err("noncanonical ML-KEM-1024 public coefficient");
                }
            }
        }
        let rho = &ek[1536..];
        let a_transpose = (0..K * K)
            .map(|ij| sample_ntt(rho, (ij / K) as u8, (ij % K) as u8))
            .collect();
        Ok(Self {
            t_hat,
            a_transpose,
            h_ek: Sha3_256::digest(ek).into(),
        })
    }
}

pub struct RosterCache {
    keys: [PublicKey; 6],
    roster: [u8; 48],
}
impl RosterCache {
    /// Rebuild every cache entry from the raw public keys authenticated by the
    /// independently supplied roster digest. There is no prover-supplied cache representation.
    pub fn authenticate(
        session: &[u8; 32],
        keys: &[Vec<u8>; 6],
        commitments: &[[u8; 48]; 3],
        trusted_roster: &[u8; 48],
    ) -> Result<Self, &'static str> {
        let ids = std::array::from_fn(|i| pqmix_relation::hash(&[&keys[i]]));
        let roster = pqmix_relation::roster_digest(session, &ids, commitments);
        if &roster != trusted_roster {
            return Err("registered ML-KEM roster digest mismatch");
        }
        for i in 0..ids.len() {
            if ids[..i].contains(&ids[i]) {
                return Err("duplicate registered ML-KEM recipient");
            }
        }
        let keys = keys
            .iter()
            .map(|ek| PublicKey::expand(ek))
            .collect::<Result<Vec<_>, _>>()?
            .try_into()
            .map_err(|_| "wrong registered role count")?;
        Ok(Self { keys, roster })
    }
    pub fn recipients(&self) -> &[PublicKey; 6] {
        &self.keys
    }
    pub fn roster(&self) -> &[u8; 48] {
        &self.roster
    }
}

// All field wires represent the unique unsigned integer in [0,3328].
// The full-adder majority expression uses one AND gate.
fn add_words(c: &mut Circuit, a: &Coeff, b: &Coeff, mut carry: Bit) -> (Coeff, Bit) {
    let sum = std::array::from_fn(|i| {
        let p = c.xor(a[i], b[i]);
        let s = c.xor(p, carry);
        let d = c.xor(a[i], carry);
        let m = c.and(p, d);
        carry = c.xor(a[i], m);
        s
    });
    (sum, carry)
}

fn add_constant(c: &mut Circuit, a: &Coeff, k: u16) -> (Coeff, Bit) {
    let mut carry = c.constant(false);
    let result = std::array::from_fn(|i| {
        let p = c.xor(a[i], carry);
        let both = c.and(a[i], carry);
        if (k >> i) & 1 == 0 {
            carry = both;
            p
        } else {
            carry = c.xor(p, both);
            c.not(p)
        }
    });
    (result, carry)
}
fn select(c: &mut Circuit, condition: Bit, yes: &Coeff, no: &Coeff) -> Coeff {
    std::array::from_fn(|i| {
        let d = c.xor(yes[i], no[i]);
        let masked = c.and(condition, d);
        c.xor(no[i], masked)
    })
}
// Input is a 13-bit value in [0,2q). At most one subtraction is needed.
// A high bit and a low-word overflow when adding 4096-q are mutually exclusive here.
fn reduce_once(c: &mut Circuit, low: &Coeff, high: Bit) -> (Coeff, Bit) {
    let (reduced, carry) = add_constant(c, low, 4096 - Q);
    let take = c.xor(high, carry);
    (select(c, take, &reduced, low), take)
}
fn add(c: &mut Circuit, x: &Coeff, y: &Coeff) -> Coeff {
    let zero = c.constant(false);
    let (low, high) = add_words(c, x, y, zero);
    reduce_once(c, &low, high).0
}
fn sub(c: &mut Circuit, x: &Coeff, y: &Coeff) -> Coeff {
    let complement = std::array::from_fn(|i| c.not(y[i]));
    let one = c.constant(true);
    let (wrapped, no_borrow) = add_words(c, x, &complement, one);
    let (corrected, _) = add_constant(c, &wrapped, Q);
    select(c, no_borrow, &wrapped, &corrected)
}

// A 4-bit public lookup is expressed in algebraic normal form. Eleven ANDs
// compute all nonlinear monomials once; every output bit is a public XOR mask
// of those monomials. No secret bit selects a native table index.
fn monomials(c: &mut Circuit, x: [Bit; 4]) -> [Bit; 16] {
    let mut p = [c.constant(true); 16];
    for mask in 1usize..16 {
        let bit = mask.trailing_zeros() as usize;
        let rest = mask & (mask - 1);
        p[mask] = if rest == 0 {
            x[bit]
        } else {
            c.and(p[rest], x[bit])
        };
    }
    p
}
fn lookup(c: &mut Circuit, mon: &[Bit; 16], mut truth: [u16; 16]) -> Coeff {
    for bit in 0..4 {
        for mask in 0..16 {
            if mask & (1 << bit) != 0 {
                truth[mask] ^= truth[mask ^ (1 << bit)];
            }
        }
    }
    std::array::from_fn(|b| {
        let mut out = c.constant(false);
        for (coefficient, &wire) in truth.iter().zip(mon) {
            if (coefficient >> b) & 1 != 0 {
                out = c.xor(out, wire);
            }
        }
        out
    })
}

struct Multiplicand {
    value: Coeff,
    windows: [[Bit; 16]; 3],
}
impl Multiplicand {
    fn new(c: &mut Circuit, value: Coeff) -> Self {
        let windows =
            std::array::from_fn(|i| monomials(c, std::array::from_fn(|b| value[4 * i + b])));
        Self { value, windows }
    }
    fn times(&self, c: &mut Circuit, k: u16) -> Coeff {
        if k == 0 {
            return [c.constant(false); 12];
        }
        if k == 1 {
            return self.value;
        }
        let pieces: [Coeff; 3] = std::array::from_fn(|i| {
            let weight = (u32::from(k) << (4 * i)) % u32::from(Q);
            let truth = std::array::from_fn(|v| ((v as u32 * weight) % u32::from(Q)) as u16);
            lookup(c, &self.windows[i], truth)
        });
        let low = add(c, &pieces[0], &pieces[1]);
        add(c, &low, &pieces[2])
    }
}
fn times(c: &mut Circuit, x: Coeff, k: u16) -> Coeff {
    if k == 0 {
        return [c.constant(false); 12];
    }
    if k == 1 {
        return x;
    }
    Multiplicand::new(c, x).times(c, k)
}

fn cbd(c: &mut Circuit, r: &[Byte], nonce: u8) -> Vec<Coeff> {
    let mut input = r.to_vec();
    input.push(std::array::from_fn(|b| c.constant((nonce >> b) & 1 != 0)));
    let bytes = shake256(c, &input, 128);
    let truth = std::array::from_fn(|v: usize| {
        let pos = (v & 3).count_ones();
        let neg = (v >> 2).count_ones();
        ((u32::from(Q) + pos - neg) % u32::from(Q)) as u16
    });
    (0..N)
        .map(|i| {
            let bits = std::array::from_fn(|b| bytes[i / 2][4 * (i % 2) + b]);
            let m = monomials(c, bits);
            lookup(c, &m, truth)
        })
        .collect()
}
fn mod_mul(a: u16, b: u16) -> u16 {
    ((u32::from(a) * u32::from(b)) % u32::from(Q)) as u16
}
fn zeta_power(mut exponent: u16) -> u16 {
    let mut a = 17;
    let mut result = 1;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = mod_mul(result, a);
        }
        a = mod_mul(a, a);
        exponent >>= 1;
    }
    result
}
fn bitrev7(x: usize) -> u16 {
    u16::from((x as u8).reverse_bits() >> 1)
}
fn ntt(c: &mut Circuit, f: &mut [Coeff]) {
    let mut k = 1;
    for len in [128, 64, 32, 16, 8, 4, 2] {
        for start in (0..N).step_by(2 * len) {
            let z = zeta_power(bitrev7(k));
            k += 1;
            for j in start..start + len {
                let a = f[j];
                let t = times(c, f[j + len], z);
                f[j + len] = sub(c, &a, &t);
                f[j] = add(c, &a, &t);
            }
        }
    }
}
fn inverse_ntt(c: &mut Circuit, f: &mut [Coeff]) {
    let mut k = 127;
    for len in [2, 4, 8, 16, 32, 64, 128] {
        for start in (0..N).step_by(2 * len) {
            let z = zeta_power(bitrev7(k));
            k -= 1;
            for j in start..start + len {
                let a = f[j];
                let b = f[j + len];
                f[j] = add(c, &a, &b);
                let d = sub(c, &b, &a);
                f[j + len] = times(c, d, z);
            }
        }
    }
    for x in f {
        *x = times(c, *x, 3303);
    }
}
// FIPS 203 Algorithms 11 and 12. Each secret y-hat coefficient is multiplied
// only by native public constants. The gamma multiplication is entirely public.
fn ntt_dot(c: &mut Circuit, pubrow: &[PublicPoly], y: &[Vec<Multiplicand>]) -> Vec<Coeff> {
    let mut result = Vec::with_capacity(N);
    for i in 0..128 {
        let gamma = zeta_power(2 * bitrev7(i) + 1);
        let mut p = [c.constant(false); 12];
        let mut q = p;
        for (a, b) in pubrow.iter().zip(y) {
            let even = 2 * i;
            let odd = even + 1;
            let e0 = b[even].times(c, a[even]);
            let e1 = b[odd].times(c, mod_mul(a[odd], gamma));
            let o0 = b[odd].times(c, a[even]);
            let o1 = b[even].times(c, a[odd]);
            let ep = add(c, &e0, &e1);
            let op = add(c, &o0, &o1);
            p = add(c, &p, &ep);
            q = add(c, &q, &op);
        }
        result.push(p);
        result.push(q);
    }
    result
}

// Fixed-shape restoring division computes floor(2^d*x/q). Its final remainder
// decides rounding (q is odd). Increment modulo 2^d drops a possible last carry.
fn compress(c: &mut Circuit, x: Coeff, d: usize) -> Vec<Bit> {
    let zero = c.constant(false);
    let mut quotient = vec![zero; d];
    let mut remainder = x;
    for bit in (0..d).rev() {
        let low = std::array::from_fn(|i| if i == 0 { zero } else { remainder[i - 1] });
        let (next, take) = reduce_once(c, &low, remainder[11]);
        remainder = next;
        quotient[bit] = take;
    }
    let (_, mut increment) = add_constant(c, &remainder, 4096 - Q.div_ceil(2));
    for bit in &mut quotient {
        let next = c.and(*bit, increment);
        *bit = c.xor(*bit, increment);
        increment = next;
    }
    quotient
}
fn encode(c: &mut Circuit, out: &mut Vec<Byte>, p: &[Coeff], d: usize) {
    let zero = c.constant(false);
    let mut byte = [zero; 8];
    let mut offset = 0;
    for &x in p {
        for bit in compress(c, x, d) {
            byte[offset] = bit;
            offset += 1;
            if offset == 8 {
                out.push(byte);
                offset = 0;
            }
        }
    }
    debug_assert_eq!(offset, 0);
}

/// FIPS 203 Algorithm 17 with a canonical public ML-KEM-1024 key and 32 private
/// coin bytes. Outputs ciphertext followed by the shared secret (RustCrypto order).
pub fn encaps(c: &mut Circuit, pk: &PublicKey, coins: &[Byte; 32]) -> (Vec<Byte>, [Byte; 32]) {
    let mut g = coins.to_vec();
    g.extend(
        pk.h_ek
            .iter()
            .map(|v| std::array::from_fn(|b| c.constant((v >> b) & 1 != 0))),
    );
    let kr = sha3_512(c, &g);
    let y: Vec<_> = (0..K)
        .map(|j| {
            let mut y = cbd(c, &kr[32..], j as u8);
            ntt(c, &mut y);
            y.into_iter()
                .map(|x| Multiplicand::new(c, x))
                .collect::<Vec<_>>()
        })
        .collect();
    let mut ct = Vec::with_capacity(EK_BYTES);
    for i in 0..=K {
        let pubrow = if i < K {
            &pk.a_transpose[i * K..(i + 1) * K]
        } else {
            &pk.t_hat[..]
        };
        let mut x = ntt_dot(c, pubrow, &y);
        inverse_ntt(c, &mut x);
        let error = cbd(c, &kr[32..], (i + K) as u8);
        for j in 0..N {
            x[j] = add(c, &x[j], &error[j]);
            if i == K {
                let one = coins[j / 8][j % 8];
                let zero = c.constant(false);
                let mu = std::array::from_fn(|b| if (1665 >> b) & 1 != 0 { one } else { zero });
                x[j] = add(c, &x[j], &mu);
            }
        }
        encode(c, &mut ct, &x, if i < K { 11 } else { 5 });
    }
    let key = std::array::from_fn(|i| kr[i]);
    (ct, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{kem::KeyExport, DecapsulationKey1024, EncapsulationKey1024, Seed, B32};

    fn value(c: &Circuit, x: &Coeff) -> u16 {
        x.iter()
            .enumerate()
            .fold(0, |n, (i, &b)| n | ((c.observe(b) as u16) << i))
    }
    fn wires(c: &mut Circuit, x: u16) -> Coeff {
        std::array::from_fn(|b| c.input((x >> b) & 1 != 0))
    }
    fn evaluate(pk: &PublicKey, m: &[u8; 32]) -> (Vec<u8>, Vec<u8>, u64) {
        let mut c = Circuit::new();
        let private = std::array::from_fn(|i| c.input_byte(m[i]));
        let (cipher, ss) = encaps(&mut c, pk, &private);
        let ct = cipher.into_iter().map(|b| c.reveal_byte(b)).collect();
        let key = ss.into_iter().map(|b| c.reveal_byte(b)).collect();
        (ct, key, c.counts().ands as u64)
    }

    #[test]
    fn public_matrix_orientation_and_fips_203_case_51() {
        let v = include_bytes!("../../relation/tests/data/nist-mlkem1024-tc51.kat");
        let pk = PublicKey::expand(&v[..1568]).unwrap();
        // Independent SHAKE128(rho || i || j), paired little-endian rejection sampling.
        assert_eq!(
            pk.a_transpose[1][..8],
            [2816, 1657, 394, 1776, 3179, 2840, 983, 2658]
        );
        assert_eq!(
            pk.a_transpose[4][..8],
            [912, 2123, 2820, 2232, 417, 595, 2769, 2363]
        );
        assert_eq!(
            pk.a_transpose[11][..8],
            [1933, 1143, 961, 2900, 1797, 2230, 835, 314]
        );
        let m: &[u8; 32] = v[1568..1600].try_into().unwrap();
        let (ct, key, ands) = evaluate(&pk, m);
        assert_eq!(ct, v[1632..]);
        assert_eq!(key, v[1600..1632]);
        assert!(ands > 0);
    }

    #[test]
    fn six_registered_keys_match_independent_rustcrypto_encapsulation() {
        let raw = std::array::from_fn(|i| {
            DecapsulationKey1024::from_seed(Seed::from([1 + i as u8; 64]))
                .encapsulation_key()
                .to_bytes()
                .to_vec()
        });
        let session = [29; 32];
        let commitments = std::array::from_fn(|i| [32 + i as u8; 48]);
        let ids = std::array::from_fn(|i| pqmix_relation::hash(&[&raw[i]]));
        let pin = pqmix_relation::roster_digest(&session, &ids, &commitments);
        let cache = RosterCache::authenticate(&session, &raw, &commitments, &pin).unwrap();
        assert_eq!(cache.roster(), &pin);
        assert_eq!(
            cache
                .recipients()
                .iter()
                .map(|k| k.a_transpose.len())
                .sum::<usize>(),
            96
        );
        for i in 0..6 {
            let m = std::array::from_fn(|j| (31 * i + 7 * j) as u8);
            let ek = EncapsulationKey1024::new(raw[i].as_slice().try_into().unwrap()).unwrap();
            let (ct, ss) = ek.encapsulate_deterministic(&B32::from(m));
            let (out, key, ands) = evaluate(&cache.recipients()[i], &m);
            assert_eq!(out, ct.as_slice());
            assert_eq!(key, ss.as_slice());
            if i == 0 {
                let other = std::array::from_fn(|j| !m[j]);
                let (ct2, ss2) = ek.encapsulate_deterministic(&B32::from(other));
                let (out2, key2, ands2) = evaluate(&cache.recipients()[i], &other);
                assert_eq!(out2, ct2.as_slice());
                assert_eq!(key2, ss2.as_slice());
                assert_eq!(ands, ands2);
            }
        }
        assert!(RosterCache::authenticate(&[0; 32], &raw, &commitments, &pin).is_err());
        let mut swapped = raw.clone();
        swapped.swap(0, 3);
        assert!(RosterCache::authenticate(&session, &swapped, &commitments, &pin).is_err());
        let mut wrong = commitments;
        wrong[0][0] ^= 1;
        assert!(RosterCache::authenticate(&session, &raw, &wrong, &pin).is_err());
        let mut invalid = raw[0].clone();
        invalid[0] = 0xff;
        invalid[1] |= 0x0f;
        assert!(PublicKey::expand(&invalid).is_err());
        assert!(PublicKey::expand(&raw[0][..1567]).is_err());
    }

    #[test]
    fn compression_matches_integer_rounding_on_every_field_element() {
        for x in 0..Q {
            for d in [5, 11] {
                let mut c = Circuit::new();
                let input = wires(&mut c, x);
                let bits = compress(&mut c, input, d);
                let actual = bits
                    .iter()
                    .enumerate()
                    .fold(0u32, |n, (i, &b)| n | ((c.observe(b) as u32) << i));
                let expected = (((u32::from(x) << d) + u32::from(Q / 2)) / u32::from(Q)) % (1 << d);
                assert_eq!(actual, expected);
            }
        }
    }

    #[test]
    fn field_corrections_and_public_multipliers_cover_boundaries() {
        for x in [0, 1, 2, 332, 1664, 1665, 2048, 3327, 3328] {
            for y in [0, 1, 17, 1065, 1664, 2048, 3303, 3328] {
                let mut c = Circuit::new();
                let a = wires(&mut c, x);
                let b = wires(&mut c, y);
                let sum = add(&mut c, &a, &b);
                let diff = sub(&mut c, &a, &b);
                let prod = times(&mut c, a, y);
                assert_eq!(value(&c, &sum), (x + y) % Q);
                assert_eq!(value(&c, &diff), (Q + x - y) % Q);
                assert_eq!(value(&c, &prod), mod_mul(x, y));
            }
        }
    }
}
