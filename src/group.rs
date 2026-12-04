use bls12_381::{G1Affine, G1Projective as G1, G2Affine, G2Projective as G2, Scalar};
use std::io::{self, Read};
use std::ops::Add;
use std::sync::OnceLock;
use subtle::{ConditionallySelectable, ConstantTimeEq};

// Precompute the 16 possible multiples at each nibble position once for each
// fixed generator. Selection scans the whole row, including for secret digits.
struct FixedBase<P>(Vec<[P; 16]>);
impl<P: Copy + Add<Output = P> + ConditionallySelectable> FixedBase<P> {
    fn new(mut base: P, zero: P) -> Self {
        let mut table = Vec::with_capacity(64);
        for _ in 0..64 {
            let mut row = [zero; 16];
            for i in 1..16 {
                row[i] = row[i - 1] + base;
            }
            base = row[15] + base;
            table.push(row);
        }
        Self(table)
    }
    fn mul(&self, scalar: Scalar, zero: P) -> P {
        let mut sum = zero;
        for (byte, rows) in scalar.to_bytes().into_iter().zip(self.0.chunks_exact(2)) {
            for (digit, row) in [byte & 15, byte >> 4].into_iter().zip(rows) {
                let mut point = zero;
                for (i, x) in row.iter().enumerate() {
                    point = P::conditional_select(&point, x, digit.ct_eq(&(i as u8)));
                }
                sum = sum + point;
            }
        }
        sum
    }
}
// Owned by one election. Public-only verification never builds the table.
pub(crate) struct ElectionBase {
    point: G1,
    compressed: [u8; 48],
    table: OnceLock<FixedBase<G1>>,
}
impl ElectionBase {
    pub(crate) fn new(point: G1) -> Self {
        Self {
            point,
            compressed: G1Affine::from(point).to_compressed(),
            table: OnceLock::new(),
        }
    }
    fn mul(&self, scalar: Scalar) -> G1 {
        self.table
            .get_or_init(|| FixedBase::new(self.point, G1::identity()))
            .mul(scalar, G1::identity())
    }
}
pub(crate) fn mul_g(k: Scalar) -> G1 {
    static BASE: OnceLock<FixedBase<G1>> = OnceLock::new();
    BASE.get_or_init(|| FixedBase::new(G1::generator(), G1::identity()))
        .mul(k, G1::identity())
}
pub(crate) fn mul_h(k: Scalar) -> G2 {
    static BASE: OnceLock<FixedBase<G2>> = OnceLock::new();
    BASE.get_or_init(|| FixedBase::new(G2::generator(), G2::identity()))
        .mul(k, G2::identity())
}

pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn bytes<const N: usize>(r: &mut impl Read) -> io::Result<[u8; N]> {
    let mut b = [0; N];
    r.read_exact(&mut b)?;
    Ok(b)
}

pub(crate) fn field(r: &mut impl Read) -> io::Result<Scalar> {
    Option::from(Scalar::from_bytes(&bytes(r)?))
        .ok_or_else(|| invalid("noncanonical field element"))
}

pub(crate) fn g1(r: &mut impl Read) -> io::Result<G1> {
    Option::<G1Affine>::from(G1Affine::from_compressed(&bytes(r)?))
        .map(Into::into)
        .ok_or_else(|| invalid("invalid G1 point"))
}

pub(crate) fn g2(r: &mut impl Read) -> io::Result<G2> {
    Option::<G2Affine>::from(G2Affine::from_compressed(&bytes(r)?))
        .map(Into::into)
        .ok_or_else(|| invalid("invalid G2 point"))
}

pub(crate) const MAX_REJECTION_ATTEMPTS: usize = 128;

pub(crate) fn random_scalar(rng: &mut impl Read) -> io::Result<Scalar> {
    for _ in 0..MAX_REJECTION_ATTEMPTS {
        let mut raw: [u8; 32] = bytes(rng)?;
        raw[31] &= 0x7f;
        if let Some(x) = Option::from(Scalar::from_bytes(&raw)) {
            return Ok(x);
        }
    }
    Err(invalid("entropy source repeatedly failed scalar sampling"))
}

pub(crate) fn random_below(rng: &mut impl Read, bound: usize) -> io::Result<usize> {
    let n = bound as u64;
    let cutoff = n.wrapping_neg() % n;
    for _ in 0..MAX_REJECTION_ATTEMPTS {
        let x = u64::from_le_bytes(bytes(rng)?);
        if x >= cutoff {
            return Ok((x % n) as usize);
        }
    }
    Err(invalid("entropy source repeatedly failed index sampling"))
}

// RFC 9380 J.10.1, empty message. BLS encodes x.c1 before x.c0 and the sign of y.
const VOTE_BASE_BYTES: [u8; 96] = [
    0xa5, 0xcb, 0x84, 0x37, 0x53, 0x5e, 0x20, 0xec, 0xff, 0xae, 0xf7, 0x75, 0x2b, 0xad, 0xdf, 0x98,
    0x03, 0x41, 0x39, 0xc3, 0x84, 0x52, 0x45, 0x8b, 0xae, 0xef, 0xab, 0x37, 0x9b, 0xa1, 0x3d, 0xff,
    0x5b, 0xf5, 0xdd, 0x71, 0xb7, 0x24, 0x18, 0x71, 0x70, 0x47, 0xf5, 0xb0, 0xf3, 0x7d, 0xa0, 0x3d,
    0x01, 0x41, 0xeb, 0xfb, 0xdc, 0xa4, 0x0e, 0xb8, 0x5b, 0x87, 0x14, 0x2e, 0x13, 0x0a, 0xb6, 0x89,
    0xc6, 0x73, 0xcf, 0x60, 0xf1, 0xa3, 0xe9, 0x8d, 0x69, 0x33, 0x52, 0x66, 0xf3, 0x0d, 0x9b, 0x8d,
    0x4a, 0xc4, 0x4c, 0x10, 0x38, 0xe9, 0xdc, 0xdd, 0x53, 0x93, 0xfa, 0xf5, 0xc4, 0x1f, 0xb7, 0x8a,
];

pub(crate) fn vote_base() -> G2 {
    static J: OnceLock<G2> = OnceLock::new();
    *J.get_or_init(|| {
        G2Affine::from_compressed(&VOTE_BASE_BYTES)
            .expect("RFC 9380 G2 vector")
            .into()
    })
}

pub(crate) type Digest = [u8; 64];
#[derive(Clone)]
pub(crate) struct Transcript(blake2b_simd::State);
impl Transcript {
    pub(crate) fn new(domain: &[u8]) -> Self {
        let mut h = Self(blake2b_simd::Params::new().hash_length(64).to_state());
        h.add(b"pqmix-ppats-v1");
        h.add(domain);
        h
    }
    pub(crate) fn add(&mut self, value: &[u8]) {
        self.0.update(&(value.len() as u64).to_le_bytes());
        self.0.update(value);
    }
    pub(crate) fn number(&mut self, n: usize) {
        self.add(&(n as u64).to_le_bytes());
    }
    pub(crate) fn digest(&self) -> Digest {
        *self.0.finalize().as_array()
    }
    pub(crate) fn challenge(&self) -> Scalar {
        Scalar::from_bytes_wide(&self.digest())
    }
}

pub(crate) fn context(domain: &[u8], pin: &Digest, indices: &[usize]) -> Transcript {
    let mut t = Transcript::new(domain);
    t.add(pin);
    for &i in indices {
        t.number(i);
    }
    t
}

#[derive(Clone, Copy)]
pub(crate) struct Cipher {
    pub d: G2,
    pub a: G1,
    pub b: G1,
}

impl ConditionallySelectable for Cipher {
    fn conditional_select(a: &Self, b: &Self, pick: subtle::Choice) -> Self {
        Self {
            d: G2::conditional_select(&a.d, &b.d, pick),
            a: G1::conditional_select(&a.a, &b.a, pick),
            b: G1::conditional_select(&a.b, &b.b, pick),
        }
    }
}

pub(crate) trait Coins: Copy {
    fn draw(rng: &mut impl Read) -> io::Result<Self>;
    fn respond(self, e: Scalar, w: Self) -> Self;
}
impl Coins for Scalar {
    fn draw(rng: &mut impl Read) -> io::Result<Self> {
        random_scalar(rng)
    }
    fn respond(self, e: Scalar, w: Self) -> Self {
        self + e * w
    }
}
#[derive(Clone, Copy)]
pub(crate) struct Blinding {
    pub r: Scalar,
    pub s: Scalar,
}
impl Coins for Blinding {
    fn draw(rng: &mut impl Read) -> io::Result<Self> {
        Ok(Self {
            r: random_scalar(rng)?,
            s: random_scalar(rng)?,
        })
    }
    fn respond(self, e: Scalar, w: Self) -> Self {
        Self {
            r: self.r + e * w.r,
            s: self.s + e * w.s,
        }
    }
}

// Public and private proofs use the same OR composition with different linear maps.
pub(crate) trait Image: Copy {
    type Witness: Coins;
    const DOMAIN: &'static [u8];
    fn encode(self, t: &mut Transcript);
    // The public map has no key parameter in its mathematical relation.
    fn bind_key(_t: &mut Transcript, _key: &ElectionBase) {}
    fn map(key: &ElectionBase, w: Self::Witness) -> Self;
    fn minus(self, b: Self) -> Self;
    fn times(self, c: Scalar) -> Self;
}
impl Image for G2 {
    type Witness = Scalar;
    const DOMAIN: &'static [u8] = b"public commitment";
    fn encode(self, t: &mut Transcript) {
        t.add(&G2Affine::from(self).to_compressed());
    }
    fn map(_: &ElectionBase, w: Scalar) -> Self {
        mul_h(w)
    }
    fn minus(self, b: Self) -> Self {
        self - b
    }
    fn times(self, c: Scalar) -> Self {
        self * c
    }
}
impl Image for Cipher {
    type Witness = Blinding;
    const DOMAIN: &'static [u8] = b"private CCE";
    fn encode(self, t: &mut Transcript) {
        self.d.encode(t);
        t.add(&G1Affine::from(self.a).to_compressed());
        t.add(&G1Affine::from(self.b).to_compressed());
    }
    fn bind_key(t: &mut Transcript, key: &ElectionBase) {
        t.add(&key.compressed);
    }
    fn map(key: &ElectionBase, w: Blinding) -> Self {
        Self {
            d: mul_h(w.r),
            a: mul_g(w.s),
            b: mul_g(w.r) + key.mul(w.s),
        }
    }
    fn minus(self, b: Self) -> Self {
        Self {
            d: self.d - b.d,
            a: self.a - b.a,
            b: self.b - b.b,
        }
    }
    fn times(self, c: Scalar) -> Self {
        Self {
            d: self.d * c,
            a: self.a * c,
            b: self.b * c,
        }
    }
}
impl Cipher {
    pub(crate) fn plus(self, v: Self) -> Self {
        Self {
            d: self.d + v.d,
            a: self.a + v.a,
            b: self.b + v.b,
        }
    }
    pub(crate) fn label(v: u8) -> Self {
        Self {
            d: vote_base() * Scalar::from(u64::from(v)),
            a: G1::identity(),
            b: G1::identity(),
        }
    }
}
