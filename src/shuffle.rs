//! Re-encryption shuffle with a cut-and-choose proof.
//!
//! A mixer outputs `out[i] = in[perm[i]] + Enc0(rho[i])`.
//!
//! The proof uses `k` shadows. Shadow `k` is the list
//! `S[j] = in[perm_k[j]] + Enc0(rho_k[j])`, fully determined by a seed. It is
//! never materialized: prover and verifier only ever need 0/1 combinations
//! of its entries, and those follow from linearity,
//!
//! ```text
//! sum_j g[j] * S[j] = sum_j g[j] * in[perm_k[j]] + Enc0(sum_j g[j] * rho_k[j]).
//! ```
//!
//! Protocol, made non-interactive with SHAKE256:
//!
//! 1. The prover commits, per shadow, to its seed, to the map `tau` with
//!    `out[tau[j]] - S[j] = Enc0(rho[tau[j]] - rho_k[j])`, and to masks
//!    `Y_r = Enc0(y_r)`.
//! 2. First challenge: `r` random 0/1 vectors `g_r` per shadow.
//! 3. The prover commits to `F_r = sum_j g_r[j] * S[j]`.
//! 4. Second challenge: one bit per shadow.
//! 5. Bit 0: reveal the seed. The verifier recomputes `F_r` and checks the
//!    commitment. Bit 1: reveal `tau`, `F_r` and
//!    `Z_r = y_r + sum_j g_r[j] * (rho[tau[j]] - rho_k[j])`. The verifier
//!    checks that `Z_r` is short and that
//!    `Enc0(Z_r) + F_r - sum_j g_r[j] * out[tau[j]]` opens the mask
//!    commitment.
//!
//! The two challenge stages and correlated batch openings need a separate
//! QROM argument for the FS profile. See SHUFFLE-STATUS.md. The replicated
//! profile uses the same private permutation and re-encryption operations
//! with its own authenticated linear checks.

use crate::hash::{bit, Digest, Hasher};
use crate::params::{Params, PART_E, PART_R};
use crate::pke::{enc0, list_digest, Ct, PublicKey, Rand};
use crate::sample::{derive, fresh_seed, invert, is_perm, Prg, Seed};
use rayon::prelude::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Number of proof attempts made so far (restarts after rejection included).
pub static ATTEMPTS: AtomicUsize = AtomicUsize::new(0);

/// What is revealed for one shadow.
#[derive(Clone, Debug)]
pub enum Open {
    Zero { seed: Seed, salt: Seed },
    One { tau: Vec<u32>, salt_tau: Seed, salt_y: Seed, f: Vec<Ct>, z: Vec<Rand> },
}

#[derive(Clone, Debug)]
pub struct ShuffleProof {
    pub h_seed: Vec<Digest>,
    pub h_tau: Vec<Digest>,
    pub h_y: Vec<Digest>,
    pub h_f: Vec<Digest>,
    pub open: Vec<Open>,
}

pub(crate) fn perm_of(seed: &Seed, n: usize) -> Vec<u32> {
    Prg::new(&derive(seed, "perm", 0), 0).perm(n)
}

pub(crate) fn rand_seed(seed: &Seed) -> Seed {
    derive(seed, "rand", 0)
}

pub(crate) fn rand_of(p: &Params, rs: &Seed, j: usize) -> Rand {
    Rand::sample(p, &mut Prg::new(rs, j as u64))
}

fn commit_seed(seed: &Seed, salt: &Seed) -> Digest {
    let mut h = Hasher::new("pqmix/shadow-seed");
    h.bytes(salt).bytes(seed);
    h.finish()
}

fn commit_tau(tau: &[u32], salt: &Seed) -> Digest {
    let mut h = Hasher::new("pqmix/shadow-tau");
    h.bytes(salt).u32s(tau);
    h.finish()
}

fn commit_cts(domain: &str, salt: &Seed, cts: &[Ct]) -> Digest {
    let mut h = Hasher::new(domain);
    h.bytes(salt).u64(cts.len() as u64);
    for c in cts {
        c.absorb(&mut h);
    }
    h.finish()
}

const NO_SALT: Seed = [0u8; 32];

fn first_challenge(p: &Params, pk: &PublicKey, ctx: &[u8], din: &Digest, dout: &Digest, n: usize, pf: &ShuffleProof) -> Digest {
    let mut h = Hasher::new("pqmix/shuffle-1");
    h.bytes(ctx).bytes(&pk.digest).bytes(din).bytes(dout).u64(n as u64).u64(p.cfg.k as u64).u64(p.cfg.r as u64);
    for list in [&pf.h_seed, &pf.h_tau, &pf.h_y] {
        for d in list.iter() {
            h.bytes(d);
        }
    }
    h.finish()
}

/// The 0/1 combination vectors of shadow `k`.
fn gammas(p: &Params, h1: &Digest, k: usize, n: usize) -> Vec<Vec<u64>> {
    (0..p.cfg.r)
        .map(|r| {
            let mut h = Hasher::new("pqmix/shuffle-gamma");
            h.bytes(h1).u64(k as u64).u64(r as u64);
            h.stream().bits(n)
        })
        .collect()
}

fn second_challenge(p: &Params, h1: &Digest, h_f: &[Digest]) -> Vec<u64> {
    let mut h = Hasher::new("pqmix/shuffle-2");
    h.bytes(h1);
    for d in h_f {
        h.bytes(d);
    }
    h.stream().bits(p.cfg.k)
}

/// `F_r = sum_j g_r[j] * S[j]` for the shadow defined by `seed`, together
/// with the combined shadow randomness `sum_j g_r[j] * rho_k[j]`.
fn shadow_combinations(p: &Params, pk: &PublicKey, input: &[Ct], seed: &Seed, g: &[Vec<u64>]) -> (Vec<Ct>, Vec<Rand>) {
    let n = input.len();
    let perm = perm_of(seed, n);
    let rs = rand_seed(seed);
    let mut acc: Vec<Ct> = g.iter().map(|_| Ct::zero(p)).collect();
    let mut rho: Vec<Rand> = g.iter().map(|_| Rand::zero(p)).collect();
    for j in 0..n {
        if !g.iter().any(|gr| bit(gr, j)) {
            continue;
        }
        let x = rand_of(p, &rs, j);
        for (r, gr) in g.iter().enumerate() {
            if bit(gr, j) {
                acc[r].add_assign(p, &input[perm[j] as usize]);
                rho[r].add_assign(&x);
            }
        }
    }
    for (c, x) in acc.iter_mut().zip(&rho) {
        c.add_assign(p, &enc0(p, pk, x));
    }
    (acc, rho)
}

/// Shuffles and re-encrypts. `secret` determines the permutation and all
/// randomness and must be kept until the proof is made, then destroyed.
pub fn mix(p: &Params, pk: &PublicKey, input: &[Ct], secret: &Seed) -> Vec<Ct> {
    let perm = perm_of(secret, input.len());
    let rs = rand_seed(secret);
    (0..input.len())
        .into_par_iter()
        .map(|i| {
            let mut c = enc0(p, pk, &rand_of(p, &rs, i));
            c.add_assign(p, &input[perm[i] as usize]);
            c
        })
        .collect()
}

struct Shadow {
    seed: Seed,
    salt: Seed,
    tau: Vec<u32>,
    salt_tau: Seed,
    salt_y: Seed,
    y: Vec<Rand>,
}

/// Proves that `output` is `mix(input, secret)`.
pub fn prove(p: &Params, pk: &PublicKey, ctx: &[u8], input: &[Ct], output: &[Ct], secret: &Seed) -> ShuffleProof {
    let n = input.len();
    assert!(n >= 1 && n <= p.cfg.n_max && output.len() == n);
    let (din, dout) = (list_digest(input), list_digest(output));
    let inv = invert(&perm_of(secret, n));
    let rs_real = rand_seed(secret);
    let (bound_r, bound_e) = (p.by_mix[PART_R] - p.beta_mix[PART_R], p.by_mix[PART_E] - p.beta_mix[PART_E]);

    loop {
        ATTEMPTS.fetch_add(1, Ordering::Relaxed);
        // Step 1: per-shadow commitments.
        let prepared: Vec<(Shadow, Digest, Digest, Digest)> = (0..p.cfg.k)
            .into_par_iter()
            .map(|_| {
                let (seed, salt, salt_tau, salt_y) = (fresh_seed(), fresh_seed(), fresh_seed(), fresh_seed());
                let tau: Vec<u32> = perm_of(&seed, n).iter().map(|&x| inv[x as usize]).collect();
                let mut prg = Prg::new(&fresh_seed(), 0);
                let y: Vec<Rand> = (0..p.cfg.r).map(|_| Rand::sample_box(p, &mut prg, p.by_mix[PART_R], p.by_mix[PART_E])).collect();
                let ycts: Vec<Ct> = y.iter().map(|m| enc0(p, pk, m)).collect();
                let (hs, ht, hy) = (commit_seed(&seed, &salt), commit_tau(&tau, &salt_tau), commit_cts("pqmix/shadow-mask", &salt_y, &ycts));
                (Shadow { seed, salt, tau, salt_tau, salt_y, y }, hs, ht, hy)
            })
            .collect();
        let mut pf = ShuffleProof {
            h_seed: prepared.iter().map(|x| x.1).collect(),
            h_tau: prepared.iter().map(|x| x.2).collect(),
            h_y: prepared.iter().map(|x| x.3).collect(),
            h_f: Vec::new(),
            open: Vec::new(),
        };
        let shadows: Vec<Shadow> = prepared.into_iter().map(|x| x.0).collect();

        // Steps 2 and 3: combinations of every shadow.
        let h1 = first_challenge(p, pk, ctx, &din, &dout, n, &pf);
        let combos: Vec<(Vec<Ct>, Vec<Rand>)> = shadows
            .par_iter()
            .enumerate()
            .map(|(k, s)| shadow_combinations(p, pk, input, &s.seed, &gammas(p, &h1, k, n)))
            .collect();
        pf.h_f = combos.iter().map(|(f, _)| commit_cts("pqmix/shadow-comb", &NO_SALT, f)).collect();

        // Steps 4 and 5.
        let c = second_challenge(p, &h1, &pf.h_f);
        let opens: Vec<Option<Open>> = shadows
            .into_par_iter()
            .zip(combos)
            .enumerate()
            .map(|(k, (s, (f, rho_star)))| {
                if !bit(&c, k) {
                    return Some(Open::Zero { seed: s.seed, salt: s.salt });
                }
                let g = gammas(p, &h1, k, n);
                let mut real: Vec<Rand> = g.iter().map(|_| Rand::zero(p)).collect();
                for j in 0..n {
                    if !g.iter().any(|gr| bit(gr, j)) {
                        continue;
                    }
                    let x = rand_of(p, &rs_real, s.tau[j] as usize);
                    for (r, gr) in g.iter().enumerate() {
                        if bit(gr, j) {
                            real[r].add_assign(&x);
                        }
                    }
                }
                let mut z = Vec::with_capacity(g.len());
                for ((mut w, star), y) in real.into_iter().zip(&rho_star).zip(&s.y) {
                    w.sub_assign(star);
                    // The tail bound fails with probability below 2^-128.
                    assert!(w.within(p.beta_mix[PART_R], p.beta_mix[PART_E]), "combined witness exceeds its tail bound");
                    w.add_assign(y);
                    if !w.within(bound_r, bound_e) {
                        return None;
                    }
                    z.push(w);
                }
                Some(Open::One { tau: s.tau, salt_tau: s.salt_tau, salt_y: s.salt_y, f, z })
            })
            .collect();
        if opens.iter().all(Option::is_some) {
            pf.open = opens.into_iter().flatten().collect();
            return pf;
        }
        // A response fell outside its box. Nothing was published; start over.
    }
}

/// Verifies a shuffle proof. Both lists must already be well-formed
/// ciphertexts (see `Ct::shape_ok`).
pub fn verify(p: &Params, pk: &PublicKey, ctx: &[u8], input: &[Ct], output: &[Ct], pf: &ShuffleProof) -> bool {
    let (n, k) = (input.len(), p.cfg.k);
    if n < 1 || n > p.cfg.n_max || output.len() != n {
        return false;
    }
    if pf.h_seed.len() != k || pf.h_tau.len() != k || pf.h_y.len() != k || pf.h_f.len() != k || pf.open.len() != k {
        return false;
    }
    if !output.par_iter().all(|c| c.shape_ok(p)) {
        return false;
    }
    let (din, dout) = (list_digest(input), list_digest(output));
    let h1 = first_challenge(p, pk, ctx, &din, &dout, n, pf);
    let c = second_challenge(p, &h1, &pf.h_f);
    let (bound_r, bound_e) = (p.by_mix[PART_R] - p.beta_mix[PART_R], p.by_mix[PART_E] - p.beta_mix[PART_E]);

    pf.open.par_iter().enumerate().all(|(i, open)| {
        let g = gammas(p, &h1, i, n);
        match (bit(&c, i), open) {
            (false, Open::Zero { seed, salt }) => {
                if commit_seed(seed, salt) != pf.h_seed[i] {
                    return false;
                }
                let (f, _) = shadow_combinations(p, pk, input, seed, &g);
                commit_cts("pqmix/shadow-comb", &NO_SALT, &f) == pf.h_f[i]
            }
            (true, Open::One { tau, salt_tau, salt_y, f, z }) => {
                if tau.len() != n || !is_perm(tau) || commit_tau(tau, salt_tau) != pf.h_tau[i] {
                    return false;
                }
                if f.len() != p.cfg.r || z.len() != p.cfg.r || !f.iter().all(|c| c.shape_ok(p)) {
                    return false;
                }
                if commit_cts("pqmix/shadow-comb", &NO_SALT, f) != pf.h_f[i] {
                    return false;
                }
                let mut ys = Vec::with_capacity(p.cfg.r);
                for ((gr, fr), zr) in g.iter().zip(f).zip(z) {
                    if !zr.shape_ok(p) || !zr.within(bound_r, bound_e) {
                        return false;
                    }
                    let mut y = enc0(p, pk, zr);
                    y.add_assign(p, fr);
                    let mut sum = Ct::zero(p);
                    for (j, &t) in tau.iter().enumerate() {
                        if bit(gr, j) {
                            sum.add_assign(p, &output[t as usize]);
                        }
                    }
                    y.sub_assign(p, &sum);
                    ys.push(y);
                }
                commit_cts("pqmix/shadow-mask", salt_y, &ys) == pf.h_y[i]
            }
            _ => false,
        }
    })
}

/// Serialized proof size in bytes for a list of `n` ciphertexts.
pub fn proof_bytes(p: &Params, pf: &ShuffleProof, n: usize) -> usize {
    let width = |b: i64| (64 - b.leading_zeros() as usize + 1).div_ceil(8);
    let z_bytes = p.cfg.n * width(p.by_mix[PART_R]) + (p.cfg.n + p.cfg.ell) * width(p.by_mix[PART_E]);
    let tau_bytes = (n * (usize::BITS - (n.max(2) - 1).leading_zeros()) as usize).div_ceil(8);
    let mut total = 4 * p.cfg.k * crate::hash::DIGEST_LEN + p.cfg.k.div_ceil(8);
    for o in &pf.open {
        total += match o {
            Open::Zero { .. } => 64,
            Open::One { .. } => tau_bytes + 64 + p.cfg.r * (p.ct_bytes() + z_bytes),
        };
    }
    total
}
