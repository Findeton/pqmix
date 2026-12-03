//! Parameters and the noise budget.
//!
//! Every bound a verifier enforces and every bound the correctness argument
//! needs is derived here from a short configuration, with exact integer
//! arithmetic. The modulus is then chosen to fit the worst case that a set of
//! accepting proofs can leave behind. DESIGN.md section 6 walks through the
//! same derivation in prose.

use crate::ring::{pow2, Ring};
use num_bigint::BigUint;
use num_traits::{One, ToPrimitive, Zero};

/// Choices a deployment makes.
#[derive(Clone, Debug)]
pub struct Config {
    /// Ring degree (power of two).
    pub n: usize,
    /// Plaintext coefficients carried per ballot.
    pub ell: usize,
    /// Plaintext modulus (odd).
    pub t: u64,
    /// Errors are uniform in `[-be, be]`; secrets are ternary.
    pub be: i64,
    /// Largest ballot list one mix may process.
    pub n_max: usize,
    pub trustees: usize,
    pub threshold: usize,
    pub mixers: usize,
    /// Statistical security of noise flooding, in bits.
    pub lambda_stat: u32,
    /// Ballot proof repetitions (each has `2n` challenges).
    pub nu: usize,
    /// Shuffle proof: shadow count and combinations per shadow.
    pub k: usize,
    pub r: usize,
    /// Decryption proof: repetitions and shared combinations.
    pub td: usize,
    pub rd: usize,
}

impl Config {
    /// Archived degree-8192 research parameters. REPLICATED.md defines the
    /// conditional security assumptions and profiles that use these values.
    pub fn candidate() -> Self {
        Config {
            n: 8192,
            ell: 30,
            t: 257,
            be: 4,
            n_max: 1 << 16,
            trustees: 3,
            threshold: 2,
            mixers: 3,
            lambda_stat: 40,
            nu: 10,
            k: 208,
            r: 4,
            td: 128,
            rd: 128,
        }
    }

    /// Small and fast, for tests only. No security.
    pub fn toy() -> Self {
        Config {
            n: 256,
            ell: 8,
            t: 257,
            be: 4,
            n_max: 64,
            trustees: 3,
            threshold: 2,
            mixers: 2,
            lambda_stat: 40,
            nu: 3,
            k: 24,
            r: 2,
            td: 16,
            rd: 16,
        }
    }
}

/// Index of the randomness parts in bound arrays.
pub const PART_R: usize = 0;
pub const PART_E: usize = 1;

#[derive(Clone, Debug)]
pub struct Params {
    pub cfg: Config,
    pub ring: Ring,
    /// Plaintext scale: `floor(q / t)`.
    pub delta: BigUint,
    pub delta_res: Vec<u64>,
    /// `2^-1 mod t`.
    pub inv2_t: u64,

    /// Ballot proof mask boxes for `(r, e1, e2, m)`, and the witness bounds.
    pub bz: [i64; 4],
    pub bz_shift: [i64; 4],

    /// Shuffle proof mask boxes for the `r` part and the error parts, and
    /// the tail bounds on the combined witness.
    pub by_mix: [i64; 2],
    pub beta_mix: [i64; 2],

    /// Honest bounds on a trustee's quorum key share and its error.
    pub key_s: i64,
    pub key_e: i64,

    /// Decryption proof mask boxes for the key share and its error.
    pub by_ds: i64,
    pub by_de: i64,
    /// Flooding noise is uniform in `[-bf, bf]`.
    pub bf: i128,
    /// Tail bound on a 0/1 combination of flooding terms.
    pub beta_big: BigUint,
    /// Decryption proof mask box for the flooding part.
    pub by_dbig: BigUint,

    /// Worst-case distance, in the doubled phase, between a decryption and
    /// its plaintext grid point when every proof verifies.
    pub worst_total: BigUint,
    /// Part of that distance a simulator cannot compute (drives `bf`).
    pub eta_unknown: BigUint,
}

fn big(x: u64) -> BigUint {
    BigUint::from(x)
}

/// `ceil(sqrt(2 * terms * ln(2 / delta)))` with `delta = 2^-168`.
///
/// Hoeffding: a sum of `terms` independent values in `[-b, b]` exceeds
/// `b * sqrt(2 * terms * ln(2/delta))` in absolute value with probability at
/// most `delta`. 168 = 128 + 40 leaves a union bound over 2^40 coordinates.
fn tail_factor(terms: u64) -> u64 {
    let ln = 169.0 * std::f64::consts::LN_2;
    ((2.0 * terms as f64 * ln).sqrt().ceil() as u64).min(terms)
}

fn binom(n: usize, k: usize) -> u64 {
    let mut r = 1u64;
    for i in 0..k.min(n - k) {
        r = r * (n - i) as u64 / (i as u64 + 1);
    }
    r
}

impl Params {
    pub fn new(cfg: Config) -> Self {
        assert!(cfg.n.is_power_of_two() && cfg.ell <= cfg.n);
        assert!(cfg.t % 2 == 1, "plaintext modulus must be odd");
        assert!(2 * cfg.be + 1 <= 256);
        assert!(cfg.threshold >= 1 && cfg.threshold <= cfg.trustees);
        let n = big(cfg.n as u64);
        let be = big(cfg.be as u64);
        let t = big(cfg.t);

        // --- ballot proof -------------------------------------------------
        // Witness parts (r, e1, e2, m). All repetitions must pass rejection
        // together, so the box is twice (coordinates * witness bound).
        let bz_shift = [1, cfg.be, cfg.be, cfg.t as i64 - 1];
        let coords_b = (cfg.nu * 4 * cfg.n) as u64;
        let bz_big: Vec<BigUint> = bz_shift.iter().map(|&s| big(2 * coords_b) * big(s as u64)).collect();
        // Two accepting transcripts give 2*ct = M * w with |w| <= n * 2 * box.
        let xb: Vec<BigUint> = bz_big.iter().map(|b| &n * 2u32 * b).collect();

        // --- shuffle proof ------------------------------------------------
        // The combined witness is a 0/1 sum of up to 2*n_max terms.
        let tf_mix = tail_factor(2 * cfg.n_max as u64);
        let beta_mix_big = [big(tf_mix), big(tf_mix) * &be];
        let coords_m = (cfg.k * cfg.r * (2 * cfg.n + cfg.ell)) as u64;
        let by_mix_big: Vec<BigUint> = beta_mix_big.iter().map(|b| big(8 * coords_m) * b).collect();
        // Extracted re-encryption randomness: shadow randomness (honest
        // bound) plus the difference of two accepted responses.
        let xm = [BigUint::one() + &by_mix_big[0] * 2u32, &be + &by_mix_big[1] * 2u32];

        // --- keys ---------------------------------------------------------
        let subsets = binom(cfg.trustees, cfg.threshold - 1);
        let dealers = (cfg.trustees - cfg.threshold + 1) as u64;
        let key_s = big(subsets * dealers);
        let key_e = &key_s * &be;

        // --- decryption proof ---------------------------------------------
        let coords_d = (cfg.td * (2 * cfg.n + cfg.rd * cfg.ell)) as u64;
        let by_ds = big(2 * coords_d) * &key_s;
        let by_de = big(2 * coords_d) * &key_e;
        let quorum = big(cfg.threshold as u64);
        // Key material a set of accepting decryption proofs guarantees.
        let s_slack = &quorum * 2u32 * &by_ds;
        let e_slack = &quorum * 2u32 * &by_de;

        // Noise in the doubled phase for key bounds (sk, ek).
        let mixers = big(cfg.mixers as u64);
        let eta = |sk: &BigUint, ek: &BigUint| -> BigUint {
            let ballot = &n * (ek * &xb[0] + sk * &xb[1]) + &xb[2] + &xb[3] + &t;
            let mix = (&n * (ek * &xm[0] + sk * &xm[1]) + &xm[1]) * 2u32;
            ballot + &mixers * mix
        };
        // Terms that involve a secret the simulator does not hold: honest
        // key with adversarial randomness, or adversarial key with honest
        // randomness.
        let layers = &mixers + 1u32;
        let eta_unknown = eta(&key_s, &key_e) + &n * 2u32 * (&e_slack * &layers + &s_slack * &layers * &be);

        let bf = pow2(cfg.lambda_stat) * &eta_unknown;
        let beta_big = &bf * tail_factor(cfg.n_max as u64);
        let by_dbig = big(2 * coords_d) * &beta_big;
        // Per trustee and ciphertext the proved error is at most 4 * box.
        let dec_err = &quorum * 8u32 * &by_dbig;
        let worst_total = eta(&s_slack, &e_slack) + dec_err + &t;

        // --- modulus ------------------------------------------------------
        let delta_min = &worst_total * 2u32 + 2u32;
        let q_min = &delta_min * &t;
        let bits = q_min.bits() as u32 + 1;
        let levels = bits.div_ceil(58) as usize;
        let prime_bits = bits.div_ceil(levels as u32) + 1;
        let ring = Ring::new(cfg.n, prime_bits, levels);
        let delta = &ring.q / &t;
        assert!(delta >= delta_min, "modulus too small for the noise budget");
        // Short key openings must be unique: 2 * slack far below sqrt(q).
        let root = pow2((ring.q_bits() / 2 - 2) as u32);
        assert!(s_slack < root && e_slack < root);

        let to_i64 = |x: &BigUint| -> i64 {
            let v = x.to_i64().expect("bound fits in i64");
            assert!(v < (1i64 << 61));
            v
        };
        let bf_i = bf.to_i128().expect("flooding bound fits in i128");
        assert!(&bf * big(cfg.n_max as u64) < pow2(125), "flooding sums must fit in i128");

        let inv2_t = (cfg.t + 1) / 2;
        Params {
            delta_res: ring.residues(&delta),
            delta,
            inv2_t,
            bz: [to_i64(&bz_big[0]), to_i64(&bz_big[1]), to_i64(&bz_big[2]), to_i64(&bz_big[3])],
            bz_shift,
            by_mix: [to_i64(&by_mix_big[0]), to_i64(&by_mix_big[1])],
            beta_mix: [to_i64(&beta_mix_big[0]), to_i64(&beta_mix_big[1])],
            key_s: to_i64(&key_s),
            key_e: to_i64(&key_e),
            by_ds: to_i64(&by_ds),
            by_de: to_i64(&by_de),
            bf: bf_i,
            beta_big,
            by_dbig,
            worst_total,
            eta_unknown,
            ring,
            cfg,
        }
    }

    pub fn levels(&self) -> usize {
        self.ring.levels()
    }

    /// Serialized size of a mix-stage ciphertext.
    pub fn ct_bytes(&self) -> usize {
        (self.cfg.n + self.cfg.ell) * self.levels() * self.ring.residue_bytes()
    }

    /// Human-readable summary of the derived values.
    pub fn report(&self) -> String {
        let lg = |x: &BigUint| if x.is_zero() { 0 } else { x.bits() };
        let c = &self.cfg;
        format!(
            "n={} ell={} t={} levels={} log2(q)={} ct={} KB\n\
             ballot boxes (bits): r={} e={} m={}\n\
             mix boxes (bits): r={} e={}   tail: r={} e={}\n\
             key share bounds: s<={} e<={}   dec boxes (bits): s={} e={} flood={}\n\
             flooding bound bits={}  unknown-noise bits={}  worst-case distance bits={}  delta bits={}\n\
             soundness (bits): ballot={:.0} shuffle={:.1} decryption={}",
            c.n,
            c.ell,
            c.t,
            self.levels(),
            self.ring.q_bits(),
            self.ct_bytes() / 1024,
            64 - self.bz[0].leading_zeros(),
            64 - self.bz[1].leading_zeros(),
            64 - self.bz[3].leading_zeros(),
            64 - self.by_mix[0].leading_zeros(),
            64 - self.by_mix[1].leading_zeros(),
            self.beta_mix[0],
            self.beta_mix[1],
            self.key_s,
            self.key_e,
            64 - self.by_ds.leading_zeros(),
            64 - self.by_de.leading_zeros(),
            lg(&self.by_dbig),
            128 - self.bf.leading_zeros(),
            lg(&self.eta_unknown),
            lg(&self.worst_total),
            lg(&self.delta),
            c.nu as f64 * ((2 * c.n) as f64).log2(),
            shuffle_soundness_bits(c.k, c.r),
            c.td.min(c.rd),
        )
    }
}

/// Soundness of the shuffle argument after Fiat-Shamir, in bits.
///
/// A cheating prover must predict one challenge bit per shadow, except for
/// "free" shadows: an honestly built shadow whose combination test happens
/// to pass although the output list is wrong, which occurs with probability
/// `2^-r` over the combination challenge. The prover can grind the first
/// challenge until `j` shadows are free, then grind the second for the other
/// `k - j` bits. The cost is about `1 / P[Bin(k, 2^-r) >= j] + 2^(k - j)`;
/// this returns the minimum over `j` of the larger exponent.
pub fn shuffle_soundness_bits(k: usize, r: usize) -> f64 {
    let f = 0.5f64.powi(r as i32);
    let mut ln_fact = vec![0.0f64; k + 1];
    for i in 1..=k {
        ln_fact[i] = ln_fact[i - 1] + (i as f64).ln();
    }
    let ln_pmf = |i: usize| ln_fact[k] - ln_fact[i] - ln_fact[k - i] + i as f64 * f.ln() + (k - i) as f64 * (1.0 - f).ln();
    let mut best = f64::INFINITY;
    let mut tail = f64::NEG_INFINITY;
    for j in (0..=k).rev() {
        let x = ln_pmf(j);
        let (hi, lo) = if tail > x { (tail, x) } else { (x, tail) };
        tail = hi + (lo - hi).exp().ln_1p();
        let grind_first = -tail / std::f64::consts::LN_2;
        let grind_second = (k - j) as f64;
        best = best.min(grind_first.max(grind_second));
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budgets_close() {
        let p = Params::new(Config::toy());
        assert!(p.delta > &p.worst_total * 2u32);
        let pc = Params::new(Config::candidate());
        println!("{}", pc.report());
        assert!(shuffle_soundness_bits(pc.cfg.k, pc.cfg.r) >= 127.0);
    }
}
