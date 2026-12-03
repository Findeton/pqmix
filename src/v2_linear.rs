//! Linear checks on replicated additive shares of bounded ballot and shuffle witnesses.
//!
//! A holder receives two coefficient-domain CRT pieces, in increasing excluded
//! trustee order. It applies the same public relation to each piece. Authenticated
//! preprocessing and the common public masked-bit input establish bitness and ranges.

use crate::hash::{Digest, Hasher};
use crate::params::Params;
use crate::pke::{Ct, PublicKey};
use crate::ring::RPoly;
use crate::v2_witness::RawBallot;
use num_bigint::BigUint;

#[derive(Clone, PartialEq, Eq)]
pub struct BallotPiece {
    pub r: RPoly,
    pub e1: RPoly,
    pub e2: RPoly,
    pub m: RPoly,
}

#[derive(Clone, PartialEq, Eq)]
pub struct MixRowPiece {
    pub weights: RPoly,
    pub r: RPoly,
    pub e1: RPoly,
    pub e2: RPoly,
}

#[derive(Clone, PartialEq, Eq)]
pub struct MixPiece {
    pub rows: Vec<MixRowPiece>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Relation {
    Cast,
    Mix(usize),
}

/// The holder's two public residual broadcasts, including the statement and
/// masked-input digests it checked. Residual blocks are CRT vectors.
#[derive(Clone, PartialEq, Eq)]
pub struct HolderResiduals {
    holder: usize,
    relation: Relation,
    statement: Digest,
    masked: Digest,
    portions: [Vec<RPoly>; 2],
}

impl HolderResiduals {
    pub fn holder(&self) -> usize {
        self.holder
    }

    pub fn is_cast(&self) -> bool {
        self.relation == Relation::Cast
    }

    pub fn is_mix(&self, rows: usize) -> bool {
        self.relation == Relation::Mix(rows)
    }

    pub fn portions(&self) -> &[Vec<RPoly>; 2] {
        &self.portions
    }

    /// Number of CRT residues in the two complete public broadcasts.
    pub fn residue_words(&self) -> usize {
        self.portions
            .iter()
            .flatten()
            .flat_map(|p| &p.0)
            .map(Vec::len)
            .sum()
    }
}

const REJECT: &str = "replicated linear relation rejected";

fn canonical(p: &Params, v: &RPoly, length: usize) -> bool {
    v.0.len() == p.levels()
        && v.0
            .iter()
            .zip(&p.ring.ms)
            .all(|(r, prime)| r.len() == length && r.iter().all(|&x| x < prime.p))
}

fn peers(id: usize) -> Result<[usize; 2], String> {
    match id {
        0 => Ok([1, 2]),
        1 => Ok([0, 2]),
        2 => Ok([0, 1]),
        _ => Err(REJECT.into()),
    }
}

fn copy_slot(holder: usize, excluded: usize) -> usize {
    debug_assert!(holder != excluded && holder < 3 && excluded < 3);
    if excluded < holder {
        excluded
    } else {
        excluded - 1
    }
}

/// One part of (a*r + e1, trunc(b*r) + e2). Input shares are in coefficient
/// form, the resulting u block is in NTT form and v is in coefficient form.
fn encrypt_piece(p: &Params, pk: &PublicKey, r: &RPoly, e1: &RPoly, e2: &RPoly) -> Ct {
    let rg = &p.ring;
    let mut rh = r.clone();
    let mut e1h = e1.clone();
    rg.ntt(&mut rh);
    rg.ntt(&mut e1h);
    let mut u = rg.mul_fixed(&pk.a, &rh);
    rg.add_assign(&mut u, &e1h);
    let mut v = rg.mul_fixed(&pk.b, &rh);
    rg.intt(&mut v);
    if e2.len() != rg.n {
        v = rg.truncate(&v, e2.len());
    }
    rg.add_assign(&mut v, e2);
    Ct { u, v }
}

fn cast_piece(
    p: &Params,
    pk: &PublicKey,
    raw: &RawBallot,
    excluded: usize,
    part: &BallotPiece,
) -> Result<Vec<RPoly>, String> {
    let n = p.cfg.n;
    if ![&part.r, &part.e1, &part.e2, &part.m]
        .into_iter()
        .all(|v| canonical(p, v, n))
        || part
            .m
            .0
            .iter()
            .any(|row| row[p.cfg.ell..].iter().any(|&x| x != 0))
    {
        return Err(REJECT.into());
    }
    let mut ct = encrypt_piece(p, pk, &part.r, &part.e1, &part.e2);
    let mut plaintext = part.m.clone();
    p.ring.scale(&mut plaintext, &p.delta_res);
    p.ring.add_assign(&mut ct.v, &plaintext);
    if excluded == 0 {
        p.ring.sub_assign(&mut ct.u, &raw.u);
        p.ring.sub_assign(&mut ct.v, &raw.v);
    }
    Ok(vec![ct.u, ct.v])
}

pub fn ballot_holder(
    p: &Params,
    pk: &PublicKey,
    raw: &RawBallot,
    statement: &Digest,
    masked: &Digest,
    holder: usize,
    local: [&BallotPiece; 2],
) -> Result<HolderResiduals, String> {
    let [i, j] = peers(holder)?;
    if ![&raw.u, &raw.v, &pk.a.v, &pk.b.v]
        .into_iter()
        .all(|v| canonical(p, v, p.cfg.n))
    {
        return Err(REJECT.into());
    }
    Ok(HolderResiduals {
        holder,
        relation: Relation::Cast,
        statement: *statement,
        masked: *masked,
        portions: [
            cast_piece(p, pk, raw, i, local[0])?,
            cast_piece(p, pk, raw, j, local[1])?,
        ],
    })
}

#[inline]
fn plus(a: u64, b: u64, modulus: u64) -> u64 {
    let sum = a + b;
    if sum >= modulus {
        sum - modulus
    } else {
        sum
    }
}

fn subtract_one(p: &Params, sums: &mut RPoly) {
    for (row, prime) in sums.0.iter_mut().zip(&p.ring.ms) {
        for x in row {
            *x = if *x == 0 { prime.p - 1 } else { *x - 1 };
        }
    }
}

fn mix_piece(
    p: &Params,
    pk: &PublicKey,
    input: &[Ct],
    output: &[Ct],
    excluded: usize,
    piece: &MixPiece,
) -> Result<Vec<RPoly>, String> {
    let rg = &p.ring;
    let rows = input.len();
    if piece.rows.len() != rows {
        return Err(REJECT.into());
    }
    let mut row_sums = rg.zero(rows);
    let mut col_sums = rg.zero(rows);
    let mut blocks = Vec::with_capacity(2 + 2 * rows);

    for (i, (row, published)) in piece.rows.iter().zip(output).enumerate() {
        if !canonical(p, &row.weights, rows)
            || !canonical(p, &row.r, p.cfg.n)
            || !canonical(p, &row.e1, p.cfg.n)
            || !canonical(p, &row.e2, p.cfg.ell)
        {
            return Err(REJECT.into());
        }
        for (level, prime) in rg.ms.iter().enumerate() {
            for (j, &weight) in row.weights.0[level].iter().enumerate() {
                row_sums.0[level][i] = plus(row_sums.0[level][i], weight, prime.p);
                col_sums.0[level][j] = plus(col_sums.0[level][j], weight, prime.p);
            }
        }
        let mut ct = encrypt_piece(p, pk, &row.r, &row.e1, &row.e2);
        for (j, source) in input.iter().enumerate() {
            let weight: Vec<_> = row.weights.0.iter().map(|limb| limb[j]).collect();
            let mut weighted = source.clone();
            rg.scale(&mut weighted.u, &weight);
            rg.scale(&mut weighted.v, &weight);
            ct.add_assign(p, &weighted);
        }
        if excluded == 0 {
            ct.sub_assign(p, published);
        }
        blocks.push(ct.u);
        blocks.push(ct.v);
    }
    if excluded == 0 {
        subtract_one(p, &mut row_sums);
        subtract_one(p, &mut col_sums);
    }
    blocks.push(row_sums);
    blocks.push(col_sums);
    Ok(blocks)
}

pub fn mix_holder(
    p: &Params,
    pk: &PublicKey,
    input: &[Ct],
    output: &[Ct],
    statement: &Digest,
    masked: &Digest,
    holder: usize,
    local: [&MixPiece; 2],
) -> Result<HolderResiduals, String> {
    let [i, j] = peers(holder)?;
    let rows = input.len();
    if rows == 0
        || rows > p.cfg.n_max
        || BigUint::from(rows) >= p.ring.q
        || output.len() != rows
        || !input.iter().chain(output).all(|ct| ct.shape_ok(p))
        || ![&pk.a.v, &pk.b.v]
            .into_iter()
            .all(|v| canonical(p, v, p.cfg.n))
    {
        return Err(REJECT.into());
    }
    Ok(HolderResiduals {
        holder,
        relation: Relation::Mix(rows),
        statement: *statement,
        masked: *masked,
        portions: [
            mix_piece(p, pk, input, output, i, local[0])?,
            mix_piece(p, pk, input, output, j, local[1])?,
        ],
    })
}

fn valid_part(p: &Params, relation: Relation, blocks: &[RPoly]) -> bool {
    match relation {
        Relation::Cast => blocks.len() == 2 && blocks.iter().all(|v| canonical(p, v, p.cfg.n)),
        Relation::Mix(rows) => {
            if rows == 0 || rows > p.cfg.n_max || blocks.len() != 2 * rows + 2 {
                return false;
            }
            let (ciphertexts, sums) = blocks.split_at(2 * rows);
            ciphertexts
                .chunks_exact(2)
                .all(|uv| canonical(p, &uv[0], p.cfg.n) && canonical(p, &uv[1], p.cfg.ell))
                && sums.iter().all(|v| canonical(p, v, rows))
        }
    }
}

fn zero_sum(p: &Params, pieces: [&[RPoly]; 3]) -> bool {
    pieces[0]
        .iter()
        .zip(pieces[1])
        .zip(pieces[2])
        .all(|((a, b), c)| {
            p.ring.ms.iter().enumerate().all(|(level, prime)| {
                a.0[level]
                    .iter()
                    .zip(&b.0[level])
                    .zip(&c.0[level])
                    .all(|((&x, &y), &z)| plus(plus(x, y, prime.p), z, prime.p) == 0)
            })
        })
}

/// Check all public residual broadcasts, including both holders of each piece.
/// The returned digest is what all three trustees must authenticate.
pub fn accept(
    p: &Params,
    statement: &Digest,
    masked: &Digest,
    holders: &[HolderResiduals; 3],
) -> Result<Digest, String> {
    let relation = holders[0].relation;
    for (id, report) in holders.iter().enumerate() {
        if report.holder != id
            || report.relation != relation
            || &report.statement != statement
            || &report.masked != masked
            || !report.portions.iter().all(|v| valid_part(p, relation, v))
        {
            return Err(REJECT.into());
        }
    }
    let mut parts: [&[RPoly]; 3] = [&[]; 3];
    for (piece, slot) in parts.iter_mut().enumerate() {
        let [h, k] = peers(piece)?;
        let first = &holders[h].portions[copy_slot(h, piece)];
        let second = &holders[k].portions[copy_slot(k, piece)];
        if first != second {
            return Err(REJECT.into());
        }
        *slot = first;
    }
    if !zero_sum(p, parts) {
        return Err(REJECT.into());
    }
    let mut hash = Hasher::new("pqmix/v2/linear/accepted");
    hash.bytes(statement).bytes(masked);
    match relation {
        Relation::Cast => {
            hash.bytes(b"ballot");
        }
        Relation::Mix(rows) => {
            hash.bytes(b"shuffle").u64(rows as u64);
        }
    }
    hash.u64(3);
    for (piece, blocks) in parts.iter().enumerate() {
        hash.u64(piece as u64).u64(blocks.len() as u64);
        for block in *blocks {
            hash.poly(block);
        }
    }
    Ok(hash.finish())
}

/// Exact public residual simulator for an accepted statement. The corrupt
/// holder knows the two pieces indexed by its peers. Every missing block is
/// their additive inverse since the accepted residual is zero. This procedure
/// simulates the residual broadcasts after the masked witness input is fixed.
pub fn simulate_accepted(
    p: &Params,
    corrupt: &HolderResiduals,
) -> Result<[HolderResiduals; 3], String> {
    let visible = peers(corrupt.holder)?;
    if !corrupt
        .portions
        .iter()
        .all(|v| valid_part(p, corrupt.relation, v))
    {
        return Err(REJECT.into());
    }
    let missing: Vec<_> = corrupt.portions[0]
        .iter()
        .zip(&corrupt.portions[1])
        .map(|(a, b)| {
            let mut needed = p.ring.zero(a.len());
            p.ring.sub_assign(&mut needed, a);
            p.ring.sub_assign(&mut needed, b);
            needed
        })
        .collect();
    let part = |index: usize| {
        if index == visible[0] {
            &corrupt.portions[0]
        } else if index == visible[1] {
            &corrupt.portions[1]
        } else {
            &missing
        }
    };
    Ok(std::array::from_fn(|holder| {
        let [i, j] = peers(holder).expect("array index is in 0..3");
        HolderResiduals {
            holder,
            relation: corrupt.relation,
            statement: corrupt.statement,
            masked: corrupt.masked,
            portions: [part(i).clone(), part(j).clone()],
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg;
    use crate::params::Config;
    use crate::pke::{enc0, Rand};
    use crate::sample::{derive, Prg};
    use crate::v2_witness::cast;

    // Deterministic local fixtures for CRT shares with sums equal to clear.
    fn split(p: &Params, clear: &RPoly, zero_from: usize) -> [RPoly; 3] {
        let mut a = p.ring.zero(clear.len());
        let mut b = a.clone();
        for (level, prime) in p.ring.ms.iter().enumerate() {
            for j in 0..zero_from {
                a.0[level][j] = prime.p - 1 - (level + j) as u64;
                b.0[level][j] = 81 + (j + 3 * level) as u64;
            }
        }
        let mut c = clear.clone();
        p.ring.sub_assign(&mut c, &a);
        p.ring.sub_assign(&mut c, &b);
        [a, b, c]
    }

    fn check_views(p: &Params, stmt: &Digest, mask: &Digest, all: &[HolderResiduals; 3]) {
        let receipt = accept(p, stmt, mask, all).unwrap();
        for held in all {
            let simulated = simulate_accepted(p, held).unwrap();
            assert!(simulated == *all);
            assert_eq!(accept(p, stmt, mask, &simulated).unwrap(), receipt);
        }
    }

    #[test]
    fn full_cast_with_local_modular_shares() {
        let p = Params::new(Config::toy());
        let (setup, _) = dkg::run(&p);
        let seed = [17; 32];
        let mut msg = vec![0; p.cfg.ell];
        msg[0] = 256;
        let raw = cast(&p, &setup.pk, &msg, &seed).unwrap();
        let mut rng = Prg::new(&derive(&seed, "ballot", 0), 0);
        let mut r = vec![0; p.cfg.n];
        let mut e1 = vec![0; p.cfg.n];
        let mut e2 = vec![0; p.cfg.n];
        rng.small(1, &mut r);
        rng.small(p.cfg.be, &mut e1);
        rng.small(p.cfg.be, &mut e2);
        let mut padded = vec![0; p.cfg.n];
        for (x, &y) in padded.iter_mut().zip(&msg) {
            *x = y as i64;
        }
        let r = split(&p, &p.ring.from_i64(&r), p.cfg.n);
        let e1 = split(&p, &p.ring.from_i64(&e1), p.cfg.n);
        let e2 = split(&p, &p.ring.from_i64(&e2), p.cfg.n);
        let m = split(&p, &p.ring.from_i64(&padded), p.cfg.ell);
        let pieces: [BallotPiece; 3] = std::array::from_fn(|i| BallotPiece {
            r: r[i].clone(),
            e1: e1[i].clone(),
            e2: e2[i].clone(),
            m: m[i].clone(),
        });
        let stmt = [73; crate::hash::DIGEST_LEN];
        let mask = [29; crate::hash::DIGEST_LEN];
        let all = std::array::from_fn(|holder| {
            let [i, j] = peers(holder).unwrap();
            ballot_holder(
                &p,
                &setup.pk,
                &raw,
                &stmt,
                &mask,
                holder,
                [&pieces[i], &pieces[j]],
            )
            .unwrap()
        });
        check_views(&p, &stmt, &mask, &all);
    }

    #[test]
    fn output_to_input_permutation_and_both_sum_constraints() {
        let p = Params::new(Config::toy());
        let (setup, _) = dkg::run(&p);
        let mut rng = Prg::new(&[49; 32], 0);
        let input: Vec<_> = (0..3)
            .map(|_| enc0(&p, &setup.pk, &Rand::sample(&p, &mut rng)))
            .collect();
        let perm = [2, 0, 1];
        let mut output = Vec::new();
        let mut pieces: [MixPiece; 3] = std::array::from_fn(|_| MixPiece { rows: Vec::new() });
        for &j in &perm {
            let rho = Rand::sample(&p, &mut rng);
            let mut out = enc0(&p, &setup.pk, &rho);
            out.add_assign(&p, &input[j]);
            output.push(out);
            let mut one_hot = vec![0; input.len()];
            one_hot[j] = 1;
            let weights = split(&p, &p.ring.from_i64(&one_hot), input.len());
            let r = split(&p, &p.ring.from_i64(&rho.r), p.cfg.n);
            let e1 = split(&p, &p.ring.from_i64(&rho.e1), p.cfg.n);
            let e2 = split(&p, &p.ring.from_i64(&rho.e2), p.cfg.ell);
            for i in 0..3 {
                pieces[i].rows.push(MixRowPiece {
                    weights: weights[i].clone(),
                    r: r[i].clone(),
                    e1: e1[i].clone(),
                    e2: e2[i].clone(),
                });
            }
        }
        let stmt = [58; crate::hash::DIGEST_LEN];
        let mask = [6; crate::hash::DIGEST_LEN];
        let all = std::array::from_fn(|holder| {
            let [i, j] = peers(holder).unwrap();
            mix_holder(
                &p,
                &setup.pk,
                &input,
                &output,
                &stmt,
                &mask,
                holder,
                [&pieces[i], &pieces[j]],
            )
            .unwrap()
        });
        check_views(&p, &stmt, &mask, &all);
    }
}
