//! Ballot encryption with a proof of plaintext knowledge.
//!
//! The voter encrypts over the full ring, `u = a*r + e1`,
//! `v = b*r + e2 + delta*m`, and proves knowledge of a short
//! `(r, e1, e2, m)`. The proof is a sigma protocol with monomial challenges
//! `X^c`, `c` in `[0, 2n)`, repeated `nu` times and made non-interactive with
//! SHAKE256. Two accepting transcripts for one commitment give
//! `(X^c - X^c') * ct = M * (z - z')`, and `2 / (X^c - X^c')` has
//! coefficients in `{-1, 0, 1}`, so `2 * ct = M * w` for a short `w`. That is
//! why decryption works on the doubled phase.
//!
//! The archived Fiat–Shamir proof binds ballot context. Its simulation and
//! extraction under active QROM adversaries remain open. The default v2 path
//! checks explicit short witnesses using replicated masked bits.

use crate::hash::{Digest, Hasher};
use crate::params::Params;
use crate::pke::{Ct, PublicKey};
use crate::ring::RPoly;
use crate::sample::{derive, fresh_seed, Prg, Seed};

/// Proof of plaintext knowledge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BallotProof {
    /// Challenge exponents, one per repetition.
    pub c: Vec<u32>,
    /// Responses for `(r, e1, e2, m)`, one group per repetition.
    pub z: Vec<[Vec<i64>; 4]>,
}

/// A cast ballot: `u` in NTT form, `v` in coefficient form, both of length `n`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ballot {
    pub u: RPoly,
    pub v: RPoly,
    pub proof: BallotProof,
}

/// What an audited ballot reveals.
#[derive(Clone, Debug)]
pub struct AuditOpening {
    pub seed: Seed,
    pub msg: Vec<u64>,
}

struct Witness {
    parts: [Vec<i64>; 4],
}

/// Private coefficient samples used by both cast profiles and the replicated applicant.
pub(crate) fn seeded_noises(p: &Params, seed: &Seed) -> [Vec<i64>; 3] {
    let n = p.cfg.n;
    let mut prg = Prg::new(&derive(seed, "ballot", 0), 0);
    let (mut r, mut e1, mut e2) = (vec![0i64; n], vec![0i64; n], vec![0i64; n]);
    prg.small(1, &mut r);
    prg.small(p.cfg.be, &mut e1);
    prg.small(p.cfg.be, &mut e2);
    [r, e1, e2]
}

fn encrypt_core(p: &Params, pk: &PublicKey, msg: &[u64], seed: &Seed) -> (RPoly, RPoly, Witness) {
    let (rg, n) = (&p.ring, p.cfg.n);
    assert_eq!(msg.len(), p.cfg.ell);
    assert!(msg.iter().all(|&x| x < p.cfg.t));
    let [r, e1, e2] = seeded_noises(p, seed);
    let mut m = vec![0i64; n];
    for (x, &y) in m.iter_mut().zip(msg) {
        *x = y as i64;
    }
    let mut rh = rg.from_i64(&r);
    rg.ntt(&mut rh);
    let mut u = rg.mul_fixed(&pk.a, &rh);
    let mut e1h = rg.from_i64(&e1);
    rg.ntt(&mut e1h);
    rg.add_assign(&mut u, &e1h);
    let mut v = rg.mul_fixed(&pk.b, &rh);
    rg.intt(&mut v);
    rg.add_assign(&mut v, &rg.from_i64(&e2));
    let mut dm = rg.from_i64(&m);
    rg.scale(&mut dm, &p.delta_res);
    rg.add_assign(&mut v, &dm);
    (u, v, Witness { parts: [r, e1, e2, m] })
}

/// Compute the archived full ciphertext for an already checked v2 witness.
pub(crate) fn seeded_ciphertext(p: &Params, pk: &PublicKey, msg: &[u64], seed: &Seed) -> (RPoly, RPoly) {
    let (u, v, _) = encrypt_core(p, pk, msg, seed);
    (u, v)
}

/// `M * y` in NTT form: `(a*y_r + y_e1, b*y_r + y_e2 + delta*y_m)`.
fn apply(p: &Params, pk: &PublicKey, y: &[Vec<i64>; 4]) -> (RPoly, RPoly) {
    let rg = &p.ring;
    let mut parts: Vec<RPoly> = y.iter().map(|v| rg.from_i64(v)).collect();
    for x in parts.iter_mut() {
        rg.ntt(x);
    }
    let mut wu = rg.mul_fixed(&pk.a, &parts[0]);
    rg.add_assign(&mut wu, &parts[1]);
    let mut wv = rg.mul_fixed(&pk.b, &parts[0]);
    rg.add_assign(&mut wv, &parts[2]);
    rg.scale(&mut parts[3], &p.delta_res);
    rg.add_assign(&mut wv, &parts[3]);
    (wu, wv)
}

/// `X^c * w` in Z[X]/(X^n + 1).
fn rotate(w: &[i64], c: usize) -> Vec<i64> {
    let n = w.len();
    let mut out = vec![0i64; n];
    for (i, &x) in w.iter().enumerate() {
        let j = (i + c) % (2 * n);
        if j < n {
            out[j] = x;
        } else {
            out[j - n] = -x;
        }
    }
    out
}

/// NTT form of the monomial `X^c`.
fn monomial(p: &Params, c: usize) -> RPoly {
    let n = p.cfg.n;
    let mut v = vec![0i64; n];
    if c < n {
        v[c] = 1;
    } else {
        v[c - n] = -1;
    }
    let mut m = p.ring.from_i64(&v);
    p.ring.ntt(&mut m);
    m
}

fn challenge(p: &Params, pk: &PublicKey, ctx: &[u8], u: &RPoly, v: &RPoly, w: &[(RPoly, RPoly)]) -> Vec<u32> {
    let mut h = Hasher::new("pqmix/ballot-proof");
    h.bytes(ctx).bytes(&pk.digest).poly(u).poly(v);
    for (wu, wv) in w {
        h.poly(wu).poly(wv);
    }
    let mut s = h.stream();
    let mask = (2 * p.cfg.n as u64) - 1;
    (0..p.cfg.nu).map(|_| (s.u64() & mask) as u32).collect()
}

/// Encrypts `msg` and proves knowledge of the plaintext. The encryption
/// randomness is derived from `seed`; keep it to audit, discard it to cast.
pub fn encrypt(p: &Params, pk: &PublicKey, ctx: &[u8], msg: &[u64], seed: &Seed) -> Ballot {
    let (u, v, wit) = encrypt_core(p, pk, msg, seed);
    let n = p.cfg.n;
    loop {
        let mut prg = Prg::new(&fresh_seed(), 0);
        let ys: Vec<[Vec<i64>; 4]> = (0..p.cfg.nu)
            .map(|_| {
                let mut y: [Vec<i64>; 4] = std::array::from_fn(|_| vec![0i64; n]);
                for (part, b) in y.iter_mut().zip(p.bz) {
                    prg.boxed(b, part);
                }
                y
            })
            .collect();
        let ws: Vec<(RPoly, RPoly)> = ys.iter().map(|y| apply(p, pk, y)).collect();
        let c = challenge(p, pk, ctx, &u, &v, &ws);
        let mut zs = Vec::with_capacity(p.cfg.nu);
        let mut ok = true;
        'reps: for (y, &ci) in ys.iter().zip(&c) {
            let mut z: [Vec<i64>; 4] = std::array::from_fn(|_| Vec::new());
            for k in 0..4 {
                let rot = rotate(&wit.parts[k], ci as usize);
                z[k] = y[k].iter().zip(&rot).map(|(a, b)| a + b).collect();
                let lim = p.bz[k] - p.bz_shift[k];
                if z[k].iter().any(|x| !(-lim..=lim).contains(x)) {
                    ok = false;
                    break 'reps;
                }
            }
            zs.push(z);
        }
        if ok {
            return Ballot { u, v, proof: BallotProof { c, z: zs } };
        }
    }
}

/// Checks the shape of a ballot and its proof of plaintext knowledge.
pub fn verify(p: &Params, pk: &PublicKey, ctx: &[u8], b: &Ballot) -> bool {
    let (rg, n) = (&p.ring, p.cfg.n);
    let full = |x: &RPoly| x.0.len() == p.levels() && x.0.iter().zip(&rg.ms).all(|(row, m)| row.len() == n && row.iter().all(|&y| y < m.p));
    if !full(&b.u) || !full(&b.v) || b.proof.c.len() != p.cfg.nu || b.proof.z.len() != p.cfg.nu {
        return false;
    }
    let mut vh = b.v.clone();
    rg.ntt(&mut vh);
    let mut ws = Vec::with_capacity(p.cfg.nu);
    for (z, &ci) in b.proof.z.iter().zip(&b.proof.c) {
        if ci as usize >= 2 * n {
            return false;
        }
        for k in 0..4 {
            let lim = p.bz[k] - p.bz_shift[k];
            if z[k].len() != n || z[k].iter().any(|x| !(-lim..=lim).contains(x)) {
                return false;
            }
        }
        let (mut wu, mut wv) = apply(p, pk, z);
        let mono = monomial(p, ci as usize);
        rg.sub_assign(&mut wu, &rg.mul(&mono, &b.u));
        rg.sub_assign(&mut wv, &rg.mul(&mono, &vh));
        ws.push((wu, wv));
    }
    challenge(p, pk, ctx, &b.u, &b.v, &ws) == b.proof.c
}

/// Checks an audited ballot: re-encrypts from the opening and compares.
pub fn audit(p: &Params, pk: &PublicKey, ctx: &[u8], b: &Ballot, open: &AuditOpening) -> bool {
    if open.msg.len() != p.cfg.ell || open.msg.iter().any(|&x| x >= p.cfg.t) {
        return false;
    }
    let (u, v, _) = encrypt_core(p, pk, &open.msg, &open.seed);
    u == b.u && v == b.v && verify(p, pk, ctx, b)
}

/// Drops the proof and the unused coefficients of `v`. Callers must have
/// verified the ballot first.
pub fn strip(p: &Params, b: &Ballot) -> Ct {
    Ct { u: b.u.clone(), v: p.ring.truncate(&b.v, p.cfg.ell) }
}

/// The ballot tracker: a digest of everything that is cast.
pub fn tracker(b: &Ballot) -> Digest {
    let mut h = Hasher::new("pqmix/tracker");
    h.poly(&b.u).poly(&b.v).u32s(&b.proof.c);
    for z in &b.proof.z {
        for part in z {
            h.i64s(part);
        }
    }
    h.finish()
}

/// Serialized size of a ballot with its proof.
pub fn ballot_bytes(p: &Params) -> usize {
    let width = |b: i64| (64 - b.leading_zeros() as usize + 1).div_ceil(8);
    let ct = 2 * p.cfg.n * p.levels() * p.ring.residue_bytes();
    let proof: usize = p.bz.iter().map(|&b| width(b) * p.cfg.n).sum::<usize>() * p.cfg.nu + 4 * p.cfg.nu;
    ct + proof
}
