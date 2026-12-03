//! Distributed key generation with replicated secret sharing.
//!
//! Shamir sharing does not suit this scheme: Lagrange coefficients are large
//! modulo q and would multiply the decryption noise. Instead the secret is a
//! sum of short pieces, `s = sum_T s_T`, one piece for every set `T` of
//! `threshold - 1` trustees, and trustee `i` holds `s_T` for every `T` that
//! does not contain `i`. Any `threshold` trustees hold every piece between
//! them; any `threshold - 1` trustees are jointly missing the piece indexed
//! by themselves. Reconstruction coefficients are all 1.
//!
//! Each piece is itself a sum of contributions from the trustees that hold
//! it. A contribution is published as `b = a*s + e` after a commit-reveal
//! round (so nobody can choose a contribution as a function of the others)
//! and is opened to the other holders, who check it exactly.
//!
//! The local harness emulates all parties in one process. The proof assumes
//! honest setup, an authenticated board and private transmission to holders.

use crate::hash::{Digest, Hasher};
use crate::params::Params;
use crate::pke::PublicKey;
use crate::ring::RPoly;
use crate::sample::{fresh_seed, Prg, Seed};

/// One published contribution to a piece.
#[derive(Clone, Debug)]
pub struct Contribution {
    pub dealer: usize,
    pub commit: Digest,
    pub salt: Seed,
    /// `a*s + e` in NTT form.
    pub b: RPoly,
}

/// Everything public about the key.
#[derive(Clone, Debug)]
pub struct DkgPublic {
    pub a_seed: Seed,
    /// The sets `T`, sorted, in lexicographic order.
    pub subsets: Vec<Vec<usize>>,
    /// Contributions per subset.
    pub contributions: Vec<Vec<Contribution>>,
    /// `b_T`: the sum of the contributions to piece `T`.
    pub b_sub: Vec<RPoly>,
    pub pk: PublicKey,
}

/// A trustee's secret: for every piece it holds, the short `(s_T, e_T)`.
#[derive(Clone, Debug)]
pub struct TrusteeKey {
    pub index: usize,
    pub pieces: Vec<Option<(Vec<i64>, Vec<i64>)>>,
}

/// All `k`-element subsets of `0..n` in lexicographic order.
pub fn subsets(n: usize, k: usize) -> Vec<Vec<usize>> {
    fn rec(start: usize, n: usize, k: usize, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if cur.len() == k {
            out.push(cur.clone());
            return;
        }
        for i in start..n {
            cur.push(i);
            rec(i + 1, n, k, cur, out);
            cur.pop();
        }
    }
    let mut out = Vec::new();
    rec(0, n, k, &mut Vec::new(), &mut out);
    out
}

/// The public polynomial `a`, uniform, in NTT form.
pub fn derive_a(p: &Params, seed: &Seed) -> RPoly {
    RPoly(
        p.ring
            .ms
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let mut prg = Prg::new(seed, i as u64);
                (0..p.cfg.n).map(|_| prg.below(m.p)).collect()
            })
            .collect(),
    )
}

fn commit(b: &RPoly, salt: &Seed) -> Digest {
    let mut h = Hasher::new("pqmix/dkg-commit");
    h.bytes(salt).poly(b);
    h.finish()
}

/// `a*s + e` in NTT form for short `s`, `e`.
pub fn key_image(p: &Params, a: &crate::ring::Fixed, s: &[i64], e: &[i64]) -> RPoly {
    let rg = &p.ring;
    let mut sh = rg.from_i64(s);
    rg.ntt(&mut sh);
    let mut b = rg.mul_fixed(a, &sh);
    let mut eh = rg.from_i64(e);
    rg.ntt(&mut eh);
    rg.add_assign(&mut b, &eh);
    b
}

/// Runs key generation for all trustees in one process.
pub fn run(p: &Params) -> (DkgPublic, Vec<TrusteeKey>) {
    let (rg, n, nt) = (&p.ring, p.cfg.n, p.cfg.trustees);
    let a_seed = fresh_seed();
    let a = rg.fix(derive_a(p, &a_seed));
    let subs = subsets(nt, p.cfg.threshold - 1);
    let mut keys: Vec<TrusteeKey> = (0..nt).map(|i| TrusteeKey { index: i, pieces: vec![None; subs.len()] }).collect();
    let mut contributions = Vec::new();
    let mut b_sub = Vec::new();
    let mut b_total = rg.zero(n);
    for (ti, t) in subs.iter().enumerate() {
        let holders: Vec<usize> = (0..nt).filter(|i| !t.contains(i)).collect();
        let (mut s_sum, mut e_sum) = (vec![0i64; n], vec![0i64; n]);
        let mut b_t = rg.zero(n);
        let mut list = Vec::new();
        for &d in &holders {
            // Round 1: the dealer commits. Round 2: it reveals and opens the
            // short values to the other holders.
            let mut prg = Prg::new(&fresh_seed(), 0);
            let (mut s, mut e) = (vec![0i64; n], vec![0i64; n]);
            prg.small(1, &mut s);
            prg.small(p.cfg.be, &mut e);
            let b = key_image(p, &a, &s, &e);
            let salt = fresh_seed();
            let c = Contribution { dealer: d, commit: commit(&b, &salt), salt, b };
            // Every other holder checks the opening exactly.
            assert!(s.iter().all(|x| x.abs() <= 1) && e.iter().all(|x| x.abs() <= p.cfg.be));
            assert_eq!(key_image(p, &a, &s, &e), c.b);
            for (x, y) in s_sum.iter_mut().zip(&s) {
                *x += y;
            }
            for (x, y) in e_sum.iter_mut().zip(&e) {
                *x += y;
            }
            rg.add_assign(&mut b_t, &c.b);
            list.push(c);
        }
        for &h in &holders {
            keys[h].pieces[ti] = Some((s_sum.clone(), e_sum.clone()));
        }
        rg.add_assign(&mut b_total, &b_t);
        contributions.push(list);
        b_sub.push(b_t);
    }
    let pk = PublicKey::new(p, a.v.clone(), b_total);
    (DkgPublic { a_seed, subsets: subs, contributions, b_sub, pk }, keys)
}

/// Checks the public key-generation record: commitments open, sums match.
pub fn verify_public(p: &Params, d: &DkgPublic) -> bool {
    let (rg, n, nt) = (&p.ring, p.cfg.n, p.cfg.trustees);
    if d.subsets != subsets(nt, p.cfg.threshold - 1) || d.contributions.len() != d.subsets.len() || d.b_sub.len() != d.subsets.len() {
        return false;
    }
    let mut total = rg.zero(n);
    for ((t, list), b_t) in d.subsets.iter().zip(&d.contributions).zip(&d.b_sub) {
        let holders: Vec<usize> = (0..nt).filter(|i| !t.contains(i)).collect();
        if list.iter().map(|c| c.dealer).collect::<Vec<_>>() != holders {
            return false;
        }
        let mut sum = rg.zero(n);
        for c in list {
            if c.b.0.len() != p.levels() || c.b.len() != n || commit(&c.b, &c.salt) != c.commit {
                return false;
            }
            rg.add_assign(&mut sum, &c.b);
        }
        if &sum != b_t {
            return false;
        }
        rg.add_assign(&mut total, b_t);
    }
    derive_a(p, &d.a_seed) == d.pk.a.v && total == d.pk.b.v
}

/// For a decrypting quorum, the trustee responsible for each piece: the
/// lowest-numbered quorum member that holds it.
pub fn assign(subsets: &[Vec<usize>], quorum: &[usize]) -> Option<Vec<usize>> {
    subsets.iter().map(|t| quorum.iter().copied().filter(|i| !t.contains(i)).min()).collect()
}

/// A valid quorum is `threshold` distinct trustees in increasing order.
pub fn quorum_ok(p: &Params, quorum: &[usize]) -> bool {
    quorum.len() == p.cfg.threshold && quorum.windows(2).all(|w| w[0] < w[1]) && quorum.iter().all(|&i| i < p.cfg.trustees)
}

/// The public image of trustee `i`'s share in a quorum: the sum of `b_T`
/// over the pieces assigned to it.
pub fn quorum_image(p: &Params, d: &DkgPublic, quorum: &[usize], i: usize) -> Option<RPoly> {
    let who = assign(&d.subsets, quorum)?;
    let mut b = p.ring.zero(p.cfg.n);
    for (ti, &w) in who.iter().enumerate() {
        if w == i {
            p.ring.add_assign(&mut b, &d.b_sub[ti]);
        }
    }
    Some(b)
}

/// The short share `(s, e)` trustee `key.index` uses in a quorum.
pub fn quorum_share(p: &Params, d: &DkgPublic, key: &TrusteeKey, quorum: &[usize]) -> (Vec<i64>, Vec<i64>) {
    let who = assign(&d.subsets, quorum).expect("quorum covers every piece");
    let (mut s, mut e) = (vec![0i64; p.cfg.n], vec![0i64; p.cfg.n]);
    for (ti, &w) in who.iter().enumerate() {
        if w == key.index {
            let (ps, pe) = key.pieces[ti].as_ref().expect("trustee holds its assigned pieces");
            for (x, y) in s.iter_mut().zip(ps) {
                *x += y;
            }
            for (x, y) in e.iter_mut().zip(pe) {
                *x += y;
            }
        }
    }
    (s, e)
}
