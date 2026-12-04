//! Three-party commit-and-open arguments for a caller-supplied fixed Boolean circuit.
//! Views are hashed as complete preimages. The wire format omits deterministic
//! parts of the two openings; the verifier reconstructs and hashes them in full.
use crate::{Bit, Circuit, GateEngine, Shares};
use anyhow::{anyhow, ensure, Context, Result};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256, Shake256Reader,
};
use std::io::{self, BufReader, BufWriter, Read, Write};

const MAGIC: &[u8; 8] = b"PQMB3FS1";
const SEED: usize = 64;
const BLIND: usize = 64;
const SALT: usize = 48;
const DIGEST: usize = 48;
const MAX_R: u16 = 768;
const HEADER: u64 = 8 + 2 + DIGEST as u64 + SALT as u64 + 4 * 8;
type Seed = [u8; SEED];
type Blind = [u8; BLIND];
type Hash = [u8; DIGEST];

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Stats {
    pub repetitions: u16,
    pub inputs: u64,
    pub ands: u64,
    pub xors: u64,
    pub nots: u64,
    pub proof_bytes: u64,
}

pub fn proof_bytes(repetitions: u16, inputs: u64, ands: u64) -> Result<u64> {
    check_reps(repetitions)?;
    let reps = u64::from(repetitions);
    // Each round has three commitments, one output-share byte and two (seed, blinder) openings.
    let prefix = HEADER + reps * (3 * DIGEST as u64 + 1 + 2 * (SEED + BLIND) as u64);
    inputs
        .checked_add(ands)
        .and_then(|n| n.checked_mul(reps.div_ceil(8)))
        .and_then(|n| n.checked_add(prefix))
        .context("proof byte length overflow")
}

fn check_reps(r: u16) -> Result<()> {
    ensure!((1..=MAX_R).contains(&r), "unsupported repetition count");
    Ok(())
}

fn stats(r: u16, c: [u64; 4]) -> Result<Stats> {
    Ok(Stats {
        repetitions: r,
        inputs: c[0],
        ands: c[1],
        xors: c[2],
        nots: c[3],
        proof_bytes: proof_bytes(r, c[0], c[1])?,
    })
}

fn array<const N: usize>(reader: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn random(bytes: &mut [u8]) -> Result<()> {
    getrandom::getrandom(bytes).map_err(|e| anyhow!("OS randomness: {e}"))
}

#[derive(Clone)]
struct Round {
    commitment: [Hash; 3],
    out: u8,
}

struct ContextData<'a> {
    statement: &'a Hash,
    salt: [u8; SALT],
    r: u16,
}

impl ContextData<'_> {
    fn init(&self, tag: &[u8]) -> Shake256 {
        let mut hash = Shake256::default();
        hash.update(MAGIC);
        hash.update(tag);
        hash.update(&self.r.to_le_bytes());
        hash.update(self.statement);
        hash.update(&self.salt);
        hash
    }
    fn party(&self, tag: &[u8], round: usize, party: usize, seed: &Seed) -> Shake256 {
        let mut h = self.init(tag);
        h.update(&(round as u16).to_le_bytes());
        h.update(&[party as u8]);
        h.update(seed);
        h
    }
    fn challenge(&self, shape: [u64; 4], rounds: &[Round]) -> Vec<u8> {
        let mut h = self.init(b"challenge\0");
        for c in shape {
            h.update(&c.to_le_bytes());
        }
        for rec in rounds {
            for c in &rec.commitment {
                h.update(c);
            }
            h.update(&[rec.out]);
        }
        // A fixed 64 bits for each coordinate, even when a coordinate repeats.
        let mut stream = h.finalize_xof();
        (0..self.r)
            .map(|_| {
                let mut buf = [0; 8];
                XofReader::read(&mut stream, &mut buf);
                (u64::from_le_bytes(buf) % 3) as u8
            })
            .collect()
    }
}

// In/out are [row][column bit], least significant column first.
fn transpose(x: &mut [u64; 64]) {
    for (shift, mask) in [
        (1, 0x5555555555555555),
        (2, 0x3333333333333333),
        (4, 0x0f0f0f0f0f0f0f0f),
        (8, 0x00ff00ff00ff00ff),
        (16, 0x0000ffff0000ffff),
        (32, 0x00000000ffffffff),
    ] {
        for block in (0..64).step_by(2 * shift) {
            for i in block..block + shift {
                let swap = ((x[i] >> shift) ^ x[i + shift]) & mask;
                x[i] ^= swap << shift;
                x[i + shift] ^= swap;
            }
        }
    }
}

struct Tape {
    lanes: Vec<Shake256Reader>,
    block: [u64; 64],
    next: usize,
}
impl Tape {
    fn bit(&mut self) -> u64 {
        if self.next == 64 {
            self.block.fill(0);
            for (i, r) in self.lanes.iter_mut().enumerate() {
                let mut b = [0; 8];
                XofReader::read(r, &mut b);
                self.block[i] = u64::from_le_bytes(b);
            }
            transpose(&mut self.block);
            self.next = 0;
        }
        let x = self.block[self.next];
        self.next += 1;
        x
    }
}

struct Views {
    hash: Vec<Vec<Shake256>>,
    event_words: [[u64; 64]; 3],
    used: usize,
    events: u64,
}

impl Views {
    fn add(&mut self, shares: Shares) {
        for (i, &value) in shares.iter().take(self.hash.len()).enumerate() {
            self.event_words[i][self.used] = value;
        }
        self.used += 1;
        self.events += 1;
        if self.used == 64 {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if self.used == 0 {
            return;
        }
        for (party, hashes) in self.hash.iter_mut().enumerate() {
            let words = &mut self.event_words[party];
            words[self.used..].fill(0);
            transpose(words);
            for (lane, h) in hashes.iter_mut().enumerate() {
                h.update(&words[lane].to_le_bytes()[..self.used.div_ceil(8)]);
            }
        }
        self.used = 0;
    }

    fn finish(mut self, out: Shares) -> Vec<Vec<Hash>> {
        self.flush();
        self.hash
            .into_iter()
            .enumerate()
            .map(|(party, hashes)| {
                hashes
                    .into_iter()
                    .enumerate()
                    .map(|(lane, mut h)| {
                        h.update(&self.events.to_le_bytes());
                        h.update(&[((out[party] >> lane) & 1) as u8]);
                        let mut result = [0; DIGEST];
                        XofReader::read(&mut h.finalize_xof(), &mut result);
                        result
                    })
                    .collect()
            })
            .collect()
    }
}

enum Mode<'a> {
    Commit,
    Emit(&'a mut dyn Write),
    Check(&'a mut dyn Read),
}

struct Engine<'a> {
    mask: u64,
    width: usize,
    choices: [u64; 3],
    in_tapes: Vec<Tape>,
    masks: Vec<Tape>,
    views: Option<Views>,
    mode: Mode<'a>,
    io_error: Option<io::Error>,
}

impl<'a> Engine<'a> {
    fn new(
        ctx: &ContextData<'_>,
        start: usize,
        seeds: &[[Seed; 3]],
        blinds: &[[Blind; 3]],
        choices: &[u8],
        mode: Mode<'a>,
    ) -> Self {
        let verify = matches!(mode, Mode::Check(_));
        let commit = !matches!(mode, Mode::Emit(_));
        let parties = if verify { 2 } else { 3 };
        let n = seeds.len();
        let mask = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
        let mut c = [0; 3];
        for (lane, &challenge) in choices.iter().enumerate() {
            c[challenge as usize] |= 1 << lane;
        }
        let actual = |lane: usize, slot: usize| {
            if verify {
                (usize::from(choices[lane]) + slot) % 3
            } else {
                slot
            }
        };
        let make_tapes = |tag: &[u8], count: usize| {
            (0..count)
                .map(|slot| Tape {
                    lanes: seeds
                        .iter()
                        .enumerate()
                        .map(|(lane, s)| {
                            ctx.party(tag, start + lane, actual(lane, slot), &s[slot])
                                .finalize_xof()
                        })
                        .collect(),
                    block: [0; 64],
                    next: 64,
                })
                .collect()
        };
        let views = commit.then(|| Views {
            hash: (0..parties)
                .map(|slot| {
                    seeds
                        .iter()
                        .enumerate()
                        .map(|(lane, s)| {
                            let mut h =
                                ctx.party(b"view\0", start + lane, actual(lane, slot), &s[slot]);
                            h.update(&blinds[lane][slot]);
                            h
                        })
                        .collect()
                })
                .collect(),
            event_words: [[0; 64]; 3],
            used: 0,
            events: 0,
        });
        Self {
            mask,
            width: n.div_ceil(8),
            choices: c,
            in_tapes: make_tapes(b"input-tape\0", 2),
            masks: make_tapes(b"and-tape\0", parties),
            views,
            mode,
            io_error: None,
        }
    }

    fn read_word(&mut self) -> u64 {
        let mut b = [0; 8];
        if self.io_error.is_none() {
            if let Mode::Check(reader) = &mut self.mode {
                if let Err(e) = reader.read_exact(&mut b[..self.width]) {
                    self.io_error = Some(e);
                }
            }
        }
        let value = u64::from_le_bytes(b);
        if value & !self.mask != 0 {
            self.io_error = Some(io::Error::new(
                io::ErrorKind::InvalidData,
                "nonzero unused response bits",
            ));
        }
        value
    }

    fn write_word(&mut self, value: u64) {
        if self.io_error.is_none() {
            if let Mode::Emit(w) = &mut self.mode {
                if let Err(e) = w.write_all(&value.to_le_bytes()[..self.width]) {
                    self.io_error = Some(e);
                }
            }
        }
    }

    fn record(&mut self, s: Shares) -> Shares {
        if let Some(v) = &mut self.views {
            v.add(s);
        }
        s
    }

    fn complete(self, out: Shares) -> Result<Option<Vec<Vec<Hash>>>> {
        if let Some(err) = self.io_error {
            return Err(err.into());
        }
        Ok(self.views.map(|h| h.finish(out)))
    }
}

impl GateEngine for Engine<'_> {
    fn lane_mask(&self) -> u64 {
        self.mask
    }

    fn input(&mut self, clear: bool) -> Shares {
        let a = self.in_tapes[0].bit();
        let b = self.in_tapes[1].bit();
        let shares = if matches!(self.mode, Mode::Check(_)) {
            let correction = self.read_word();
            if correction & self.choices[0] != 0 {
                self.io_error = Some(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "nonzero hidden input padding",
                ));
            }
            [
                (a & !self.choices[2]) | (correction & self.choices[2]),
                (b & !self.choices[1]) | (correction & self.choices[1]),
                0,
            ]
        } else {
            let c = a ^ b ^ if clear { self.mask } else { 0 };
            self.write_word(c & !self.choices[0]);
            [a, b, c]
        };
        self.record(shares)
    }

    fn and(&mut self, x: Shares, y: Shares) -> Shares {
        let r0 = self.masks[0].bit();
        let r1 = self.masks[1].bit();
        let z0 = and_share(x[0], x[1], y[0], y[1], r0, r1);
        let shares = if matches!(self.mode, Mode::Check(_)) {
            [z0, self.read_word(), 0]
        } else {
            let r2 = self.masks[2].bit();
            let z1 = and_share(x[1], x[2], y[1], y[2], r1, r2);
            let z2 = and_share(x[2], x[0], y[2], y[0], r2, r0);
            self.write_word(
                (z1 & self.choices[0]) | (z2 & self.choices[1]) | (z0 & self.choices[2]),
            );
            [z0, z1, z2]
        };
        self.record(shares)
    }
}

#[inline]
fn and_share(x: u64, x_next: u64, y: u64, y_next: u64, r: u64, r_next: u64) -> u64 {
    (x & y) ^ (x & y_next) ^ (x_next & y) ^ r ^ r_next
}

fn evaluate<F>(engine: &mut Engine<'_>, f: &F) -> Result<(Shares, [u64; 4])>
where
    F: Fn(&mut Circuit<'_>) -> Result<Bit>,
{
    let mut c = Circuit::with_engine(engine);
    let bit = f(&mut c)?;
    let out = c.shares(bit);
    let s = c.counts();
    Ok((
        out,
        [s.inputs as u64, s.ands as u64, s.xors as u64, s.nots as u64],
    ))
}

fn share(bits: u64, lane: usize) -> u8 {
    ((bits >> lane) & 1) as u8
}

pub fn prove<W, F>(out: W, statement: &Hash, repetitions: u16, build: F) -> Result<Stats>
where
    W: Write,
    F: Fn(&mut Circuit<'_>) -> Result<Bit>,
{
    check_reps(repetitions)?;
    let n = usize::from(repetitions);
    let mut salt = [0; SALT];
    random(&mut salt)?;
    let ctx = ContextData {
        statement,
        salt,
        r: repetitions,
    };
    let mut seeds = vec![[[0; SEED]; 3]; n];
    let mut blinds = vec![[[0; BLIND]; 3]; n];
    for row in &mut blinds {
        for blind in row {
            random(blind)?;
        }
    }
    let mut rounds = Vec::with_capacity(n);
    let mut recorded_shape = None;
    for (batch, slice) in seeds.chunks_mut(64).enumerate() {
        for row in slice.iter_mut() {
            for s in row {
                random(s)?;
            }
        }
        let mut engine = Engine::new(
            &ctx,
            64 * batch,
            slice,
            &blinds[64 * batch..64 * batch + slice.len()],
            &[],
            Mode::Commit,
        );
        let (out, shape) = evaluate(&mut engine, &build)?;
        ensure!(
            out[0] ^ out[1] ^ out[2] == engine.mask,
            "witness does not satisfy the circuit"
        );
        let h = engine.complete(out)?.context("missing view hashes")?;
        ensure!(
            recorded_shape.get_or_insert(shape) == &shape,
            "circuit shape changed"
        );
        for lane in 0..slice.len() {
            rounds.push(Round {
                commitment: [h[0][lane], h[1][lane], h[2][lane]],
                out: share(out[0], lane) | (share(out[1], lane) << 1) | (share(out[2], lane) << 2),
            });
        }
    }
    let shape = recorded_shape.context("empty proving shape")?;
    let stats = stats(repetitions, shape)?;
    let challenge = ctx.challenge(shape, &rounds);
    let mut wire = BufWriter::with_capacity(1 << 17, out);
    wire.write_all(MAGIC)?;
    wire.write_all(&repetitions.to_le_bytes())?;
    wire.write_all(statement)?;
    wire.write_all(&salt)?;
    for value in shape {
        wire.write_all(&value.to_le_bytes())?;
    }
    for rec in &rounds {
        for h in &rec.commitment {
            wire.write_all(h)?;
        }
        wire.write_all(&[rec.out])?;
    }
    for (batch, slice) in seeds.chunks(64).enumerate() {
        let start = batch * 64;
        let choices = &challenge[start..start + slice.len()];
        let block_blinds = &blinds[start..start + slice.len()];
        for ((keys, blind), &e) in slice.iter().zip(block_blinds).zip(choices) {
            let a = usize::from(e);
            wire.write_all(&keys[a])?;
            wire.write_all(&blind[a])?;
            wire.write_all(&keys[(a + 1) % 3])?;
            wire.write_all(&blind[(a + 1) % 3])?;
        }
        let mut engine = Engine::new(
            &ctx,
            start,
            slice,
            block_blinds,
            choices,
            Mode::Emit(&mut wire),
        );
        let (out, again) = evaluate(&mut engine, &build)?;
        ensure!(shape == again, "second-pass circuit shape changed");
        for lane in 0..slice.len() {
            let output =
                share(out[0], lane) | (share(out[1], lane) << 1) | (share(out[2], lane) << 2);
            ensure!(
                output == rounds[start + lane].out,
                "second-pass circuit output changed"
            );
        }
        engine.complete(out)?;
    }
    wire.flush()?;
    Ok(stats)
}

pub fn verify<R, F>(input: R, statement: &Hash, repetitions: u16, build: F) -> Result<Stats>
where
    R: Read,
    F: Fn(&mut Circuit<'_>) -> Result<Bit>,
{
    check_reps(repetitions)?;
    let mut wire = BufReader::with_capacity(1 << 17, input);
    ensure!(&array::<8>(&mut wire)? == MAGIC, "unknown proof format");
    ensure!(
        u16::from_le_bytes(array(&mut wire)?) == repetitions,
        "unexpected proof repetitions"
    );
    ensure!(
        &array::<DIGEST>(&mut wire)? == statement,
        "unexpected public statement"
    );
    let ctx = ContextData {
        statement,
        salt: array(&mut wire)?,
        r: repetitions,
    };
    let mut shape = [0; 4];
    for x in &mut shape {
        *x = u64::from_le_bytes(array(&mut wire)?);
    }
    let stats = stats(repetitions, shape)?;
    let n = usize::from(repetitions);
    let mut rounds = Vec::with_capacity(n);
    for _ in 0..n {
        let commitment = [array(&mut wire)?, array(&mut wire)?, array(&mut wire)?];
        let [out] = array(&mut wire)?;
        ensure!(
            out < 8 && out.count_ones() % 2 == 1,
            "inconsistent output shares"
        );
        rounds.push(Round { commitment, out });
    }
    let challenge = ctx.challenge(shape, &rounds);
    for (batch, slice) in rounds.chunks(64).enumerate() {
        let start = batch * 64;
        let choices = &challenge[start..start + slice.len()];
        let mut seeds = Vec::with_capacity(slice.len());
        let mut blinds = Vec::with_capacity(slice.len());
        for _ in slice {
            let ka = array(&mut wire)?;
            let ba = array(&mut wire)?;
            let kb = array(&mut wire)?;
            let bb = array(&mut wire)?;
            seeds.push([ka, kb, [0; SEED]]);
            blinds.push([ba, bb, [0; BLIND]]);
        }
        let mut engine = Engine::new(
            &ctx,
            start,
            &seeds,
            &blinds,
            choices,
            Mode::Check(&mut wire),
        );
        let (out, observed) = evaluate(&mut engine, &build)?;
        let h = engine.complete(out)?.context("missing opened views")?;
        ensure!(shape == observed, "circuit shape mismatch");
        for (lane, r) in slice.iter().enumerate() {
            for slot in 0..2 {
                let id = (usize::from(choices[lane]) + slot) % 3;
                ensure!(
                    share(out[slot], lane) == ((r.out >> id) & 1),
                    "opened output share mismatch"
                );
                ensure!(
                    h[slot][lane] == r.commitment[id],
                    "opened commitment mismatch"
                );
            }
        }
    }
    let mut extra = [0; 1];
    ensure!(
        std::io::Read::read(&mut wire, &mut extra)? == 0,
        "trailing proof data"
    );
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn formula(c: &mut Circuit<'_>, clear: bool) -> Result<Bit> {
        let left = c.input(clear);
        let right = c.input(true);
        let mut value = c.and(left, right);
        // Distinct witness bits drive more than one transposition block.
        for _ in 0..78 {
            let zero = c.input(false);
            let change = c.and(value, zero);
            value = c.xor(value, change);
        }
        Ok(value)
    }

    #[test]
    fn transpose_matches_scalar_bits() {
        let initial =
            std::array::from_fn::<_, 64, _>(|i| (i as u64).wrapping_mul(0xd6e8feb86659fd93));
        let mut matrix = initial;
        transpose(&mut matrix);
        for i in 0..64 {
            for j in 0..64 {
                assert_eq!((matrix[i] >> j) & 1, (initial[j] >> i) & 1);
            }
        }
        transpose(&mut matrix);
        assert_eq!(matrix, initial);
    }

    #[test]
    fn real_arguments_reconstruct_both_views_and_check_framing() {
        let context = [91; 48];
        for r in [1, 65, 219, 512] {
            let mut proof = Vec::new();
            let measurements = prove(&mut proof, &context, r, |c| formula(c, true)).unwrap();
            assert_eq!(measurements.proof_bytes, proof.len() as u64);
            let observed = verify(proof.as_slice(), &context, r, |c| formula(c, false)).unwrap();
            assert_eq!(observed, measurements);
            assert!(verify(proof.as_slice(), &[90; 48], r, |c| formula(c, false)).is_err());
            assert!(verify(proof.as_slice(), &context, r + 1, |c| formula(c, false)).is_err());
            let last = proof.len() - 1;
            let saved = proof[last];
            proof[last] ^= 1;
            assert!(verify(proof.as_slice(), &context, r, |c| formula(c, false)).is_err());
            proof[last] = saved;
            assert!(verify(&proof[..last], &context, r, |c| formula(c, false)).is_err());
            proof.push(0);
            assert!(verify(proof.as_slice(), &context, r, |c| formula(c, false)).is_err());
        }
        assert!(prove(Vec::new(), &context, 1, |c| formula(c, false)).is_err());
    }

    #[test]
    fn independently_generated_openings_differ() {
        let mut first = Vec::new();
        let mut second = Vec::new();
        let s = [55; 48];
        prove(&mut first, &s, 3, |c| formula(c, true)).unwrap();
        prove(&mut second, &s, 3, |c| formula(c, true)).unwrap();
        assert_ne!(first, second);
        verify(first.as_slice(), &s, 3, |c| formula(c, false)).unwrap();
        verify(second.as_slice(), &s, 3, |c| formula(c, false)).unwrap();
    }
}
