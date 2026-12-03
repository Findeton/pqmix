//! One-use private-input masks for the replicated relation checker.
//!
//! Each dealer bit a is delivered in the clear only to its applicant and in
//! replicated additive CRT shares only to the corresponding trustee holders.
//! The public e = value XOR a turns those shares into shares of the submitted
//! bit using a public linear operation over Z_q. Production would require
//! private authenticated delivery and independent machines for the three roles.

use crate::ballot;
use crate::hash::{Digest, Hasher};
use crate::params::Params;
use crate::ring::RPoly;
use crate::sample::{fresh_seed, Prg, Seed};
use crate::shuffle;
use crate::v2_linear::{BallotPiece, MixPiece, MixRowPiece};

const REJECT: &str = "private bit-input validation failed";
const TOO_LARGE: &str = "private bit-input allocation exceeds available resources";

#[derive(Clone, Copy)]
enum Role {
    Ballot,
    Mix(usize),
}

impl Role {
    fn count(self, p: &Params) -> Result<usize, String> {
        let n = p.cfg.n;
        let ell = p.cfg.ell;
        if p.cfg.t != 257 || p.cfg.be != 4 || ell == 0 || ell > n {
            return Err(REJECT.into());
        }
        match self {
            Self::Ballot => n
                .checked_mul(10)
                .and_then(|k| k.checked_add(ell.checked_mul(9)?)),
            Self::Mix(rows) if rows > 0 && rows <= p.cfg.n_max && rows <= u32::MAX as usize => n
                .checked_mul(6)
                .and_then(|k| k.checked_add(ell.checked_mul(4)?))
                .and_then(|k| k.checked_add(rows))
                .and_then(|k| k.checked_mul(rows)),
            Self::Mix(_) => None,
        }
        .ok_or_else(|| REJECT.into())
    }

    fn binding(
        self,
        p: &Params,
        scope: &Digest,
        index: usize,
        id: u64,
        ticket: &Seed,
        count: usize,
    ) -> Digest {
        let mut h = Hasher::new("pqmix/v2/replicated/input-mask-batch");
        let (tag, rows) = match self {
            Self::Ballot => (1, 0),
            Self::Mix(n) => (2, n),
        };
        h.bytes(scope)
            .u64(tag)
            .u64(index as u64)
            .u64(id)
            .u64(rows as u64)
            .bytes(ticket)
            .u64(count as u64)
            .u64(p.cfg.n as u64)
            .u64(p.cfg.ell as u64)
            .u64(p.cfg.t)
            .u64(p.cfg.be as u64)
            .u64(p.levels() as u64);
        for m in &p.ring.ms {
            h.u64(m.p);
        }
        h.finish()
    }
}

fn get_bit(packed: &[u8], i: usize) -> u8 {
    (packed[i / 8] >> (i % 8)) & 1
}

fn clear_tail(bytes: &mut [u8], count: usize) {
    let used = count % 8;
    if used != 0 {
        *bytes.last_mut().expect("nonempty bit tape") &= (1 << used) - 1;
    }
}

fn zeros<T: Default + Clone>(size: usize) -> Result<Vec<T>, String> {
    let mut out = Vec::new();
    out.try_reserve_exact(size).map_err(|_| TOO_LARGE)?;
    out.resize(size, T::default());
    Ok(out)
}

/// The applicant's public authenticated input. The scope identifies the full
/// ballot or mix statement. Spare high bits in the last byte are always zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskedInput {
    pub batch_id: Seed,
    pub binding: Digest,
    pub bit_count: usize,
    pub packed: Vec<u8>,
}

impl MaskedInput {
    fn validate(
        &self,
        p: &Params,
        scope: &Digest,
        index: usize,
        id: u64,
        role: Role,
    ) -> Result<Digest, String> {
        let count = role.count(p)?;
        if self.bit_count != count
            || self.packed.len() != count.div_ceil(8)
            || (count % 8 != 0 && (self.packed[count / 8] >> (count % 8)) != 0)
            || self.binding != role.binding(p, scope, index, id, &self.batch_id, count)
        {
            return Err(REJECT.into());
        }
        let mut h = Hasher::new("pqmix/v2/replicated/public-masked-input");
        h.bytes(&self.binding).u64(count as u64).bytes(&self.packed);
        Ok(h.finish())
    }

    pub fn validate_ballot(
        &self,
        p: &Params,
        scope: &Digest,
        slot: usize,
        id: u64,
    ) -> Result<Digest, String> {
        self.validate(p, scope, slot, id, Role::Ballot)
    }

    pub fn validate_mix(
        &self,
        p: &Params,
        scope: &Digest,
        stage: usize,
        id: u64,
        rows: usize,
    ) -> Result<Digest, String> {
        self.validate(p, scope, stage, id, Role::Mix(rows))
    }
}

/// Private clear random bits delivered to the applicant. Consumed on first use.
pub struct ApplicantMasks {
    batch_id: Seed,
    binding: Digest,
    count: usize,
    pads: Vec<u8>,
}

impl ApplicantMasks {
    /// Low-level applicant API. Every wire must be a bit, including for a
    /// malicious party choosing a witness outside the honest seed image.
    pub fn mask_bits(self, bits: &[u8]) -> Result<MaskedInput, String> {
        if bits.len() != self.count || bits.iter().any(|&b| b > 1) {
            return Err(REJECT.into());
        }
        let mut packed = self.pads;
        for (j, &b) in bits.iter().enumerate() {
            packed[j / 8] ^= b << (j % 8);
        }
        Ok(MaskedInput {
            batch_id: self.batch_id,
            binding: self.binding,
            bit_count: self.count,
            packed,
        })
    }

    fn check_scope(
        &self,
        p: &Params,
        scope: &Digest,
        index: usize,
        id: u64,
        role: Role,
    ) -> Result<(), String> {
        let count = role.count(p)?;
        if count != self.count
            || self.binding != role.binding(p, scope, index, id, &self.batch_id, count)
        {
            return Err(REJECT.into());
        }
        Ok(())
    }

    pub fn ballot(
        self,
        p: &Params,
        scope: &Digest,
        slot: usize,
        id: u64,
        msg: &[u64],
        seed: &Seed,
    ) -> Result<MaskedInput, String> {
        self.check_scope(p, scope, slot, id, Role::Ballot)?;
        if msg.len() != p.cfg.ell || msg.iter().any(|&m| m >= p.cfg.t) {
            return Err(REJECT.into());
        }
        let [r, e1, e2] = ballot::seeded_noises(p, seed);
        let mut bits = Vec::with_capacity(self.count);
        append_centered(&mut bits, &r, 1, 1);
        append_centered(&mut bits, &e1, 4, 3);
        append_centered(&mut bits, &e2, 4, 3);
        for &m in msg {
            append_bounded(&mut bits, m, 8);
        }
        self.mask_bits(&bits)
    }

    pub fn mix(
        self,
        p: &Params,
        scope: &Digest,
        stage: usize,
        id: u64,
        rows: usize,
        seed: &Seed,
    ) -> Result<MaskedInput, String> {
        self.check_scope(p, scope, stage, id, Role::Mix(rows))?;
        let perm = shuffle::perm_of(seed, rows);
        let coins = shuffle::rand_seed(seed);
        let mut bits = Vec::with_capacity(self.count);
        for (out, input) in perm.into_iter().enumerate() {
            for j in 0..rows {
                bits.push(u8::from(j == input as usize));
            }
            let rho = shuffle::rand_of(p, &coins, out);
            append_centered(&mut bits, &rho.r, 1, 1);
            append_centered(&mut bits, &rho.e1, 4, 3);
            append_centered(&mut bits, &rho.e2, 4, 3);
        }
        self.mask_bits(&bits)
    }
}

// Values from 0 through 2^k use k binary-weighted bits and one unit bit.
// Every possible bit string is in range, even if the encoding is nonunique.
fn append_bounded(out: &mut Vec<u8>, value: u64, k: u32) {
    let max = 1u64 << k;
    let low = value.min(max - 1);
    for j in 0..k {
        out.push(((low >> j) & 1) as u8);
    }
    out.push(u8::from(value == max));
}

fn append_centered(out: &mut Vec<u8>, values: &[i64], shift: i64, k: u32) {
    for &v in values {
        append_bounded(out, (v + shift) as u64, k);
    }
}

/// In-process container for the six distinct trustee-local tape copies. No clear
/// dealer bit or sampler key survives in this object. Copies have order
/// [excluded trustee][holder ordinal in ascending trustee order].
pub struct HolderMasks {
    batch_id: Seed,
    binding: Digest,
    shares: [[RPoly; 2]; 3],
}

/// One authenticated applicant allocation scheduled before any vote or shuffle
/// statement exists. Randomness depends only on public circuit dimensions.
/// Local role endpoints bind it once to the eventual public statement.
pub struct OfflineInput {
    role: Role,
    index: usize,
    id: u64,
    n: usize,
    ell: usize,
    primes: Vec<u64>,
    batch_id: Seed,
    count: usize,
    pads: Vec<u8>,
    shares: [[RPoly; 2]; 3],
}

/// Bound applicant and trustee endpoints. The trusted dealer has finished when
/// OfflineInput is constructed and does not receive the online statement.
pub struct PrivateInput {
    applicant: ApplicantMasks,
    trustees: HolderMasks,
}

impl OfflineInput {
    fn prepare(p: &Params, index: usize, id: u64, role: Role) -> Result<Self, String> {
        let count = role.count(p)?;
        let batch_id = fresh_seed();
        let mut prg = Prg::new(&fresh_seed(), 0);
        let mut pads: Vec<u8> = zeros(count.div_ceil(8))?;
        for chunk in pads.chunks_mut(8) {
            let bytes = prg.u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        clear_tail(&mut pads, count);
        let mut pieces: [RPoly; 3] = std::array::from_fn(|_| RPoly(Vec::new()));
        for prime in &p.ring.ms {
            let q = prime.p;
            let mut first = zeros::<u64>(count)?;
            let mut second = zeros::<u64>(count)?;
            let mut third = zeros::<u64>(count)?;
            for i in 0..count {
                let a = u64::from(get_bit(&pads, i));
                let s0 = prg.below(q);
                let s1 = prg.below(q);
                let sum = if s0 >= q - s1 { s0 - (q - s1) } else { s0 + s1 };
                first[i] = s0;
                second[i] = s1;
                third[i] = if sum > a { q - (sum - a) } else { a - sum };
            }
            pieces[0].0.push(first);
            pieces[1].0.push(second);
            pieces[2].0.push(third);
        }
        Ok(Self {
            role,
            index,
            id,
            n: p.cfg.n,
            ell: p.cfg.ell,
            primes: p.ring.ms.iter().map(|m| m.p).collect(),
            batch_id,
            count,
            pads,
            shares: pieces.map(|p| [p.clone(), p]),
        })
    }

    pub fn ballot(p: &Params, slot: usize, id: u64) -> Result<Self, String> {
        Self::prepare(p, slot, id, Role::Ballot)
    }

    pub fn mix(p: &Params, stage: usize, id: u64, rows: usize) -> Result<Self, String> {
        Self::prepare(p, stage, id, Role::Mix(rows))
    }

    /// The two raw tapes that a statically corrupt holder receives before the
    /// public statement is chosen. The applicant's clear bits are private.
    pub fn observed_by(&self, holder: usize) -> Result<(&Seed, [&RPoly; 2]), String> {
        if holder >= 3 {
            return Err(REJECT.into());
        }
        Ok((
            &self.batch_id,
            std::array::from_fn(|i| {
                let piece = held_piece(holder, i);
                let copy = holder - usize::from(piece < holder);
                &self.shares[piece][copy]
            }),
        ))
    }

    /// Bind a one-use allocation at the endpoints. All inputs in this step
    /// are public, so the dealer need not be present to derive the same tag.
    pub fn bind(self, p: &Params, scope: &Digest) -> Result<PrivateInput, String> {
        if self.n != p.cfg.n
            || self.ell != p.cfg.ell
            || self.count != self.role.count(p)?
            || !self
                .primes
                .iter()
                .copied()
                .eq(p.ring.ms.iter().map(|m| m.p))
        {
            return Err(REJECT.into());
        }
        let binding = self
            .role
            .binding(p, scope, self.index, self.id, &self.batch_id, self.count);
        Ok(PrivateInput {
            applicant: ApplicantMasks {
                batch_id: self.batch_id,
                binding,
                count: self.count,
                pads: self.pads,
            },
            trustees: HolderMasks {
                batch_id: self.batch_id,
                binding,
                shares: self.shares,
            },
        })
    }
}

impl PrivateInput {
    pub fn ballot(p: &Params, scope: &Digest, slot: usize, id: u64) -> Result<Self, String> {
        OfflineInput::ballot(p, slot, id)?.bind(p, scope)
    }

    pub fn mix(
        p: &Params,
        scope: &Digest,
        stage: usize,
        id: u64,
        rows: usize,
    ) -> Result<Self, String> {
        OfflineInput::mix(p, stage, id, rows)?.bind(p, scope)
    }

    pub fn split(self) -> (ApplicantMasks, HolderMasks) {
        (self.applicant, self.trustees)
    }

    pub fn submit_ballot(
        self,
        p: &Params,
        scope: &Digest,
        slot: usize,
        id: u64,
        msg: &[u64],
        seed: &Seed,
    ) -> Result<BallotInputs, String> {
        let (applicant, trustees) = self.split();
        let public = applicant.ballot(p, scope, slot, id, msg, seed)?;
        let holders = trustees.ballot(p, scope, slot, id, &public)?;
        Ok(BallotInputs { public, holders })
    }

    pub fn submit_mix(
        self,
        p: &Params,
        scope: &Digest,
        stage: usize,
        id: u64,
        rows: usize,
        seed: &Seed,
    ) -> Result<MixInputs, String> {
        let (applicant, trustees) = self.split();
        let public = applicant.mix(p, scope, stage, id, rows, seed)?;
        let holders = trustees.mix(p, scope, stage, id, rows, &public)?;
        Ok(MixInputs { public, holders })
    }
}

pub struct BallotInputs {
    pub public: MaskedInput,
    pub holders: [[BallotPiece; 2]; 3],
}

pub struct MixInputs {
    pub public: MaskedInput,
    pub holders: [[MixPiece; 2]; 3],
}

/// Raw mask shares observed by one static corrupt trustee. The two tape
/// indices are the excluded-trustee indices different from holder, in
/// ascending order. Public e is included separately as MaskedInput.
pub struct CorruptBitView {
    pub holder: usize,
    pub batch_id: Seed,
    pub binding: Digest,
    pub raw_tapes: [RPoly; 2],
}

fn held_piece(holder: usize, index: usize) -> usize {
    index + usize::from(index >= holder)
}

/// The simulator can deliver the two raw offline tapes at their real time of
/// delivery, before the adversary chooses a later public statement. Sampling
/// its uniform masked input is deferred until that honest submission occurs.
pub struct SimulatedOffline<'a> {
    p: &'a Params,
    index: usize,
    id: u64,
    role: Role,
    count: usize,
    holder: usize,
    batch_id: Seed,
    raw_tapes: [RPoly; 2],
}

impl<'a> SimulatedOffline<'a> {
    fn new(
        p: &'a Params,
        index: usize,
        id: u64,
        role: Role,
        holder: usize,
    ) -> Result<Self, String> {
        if holder >= 3 {
            return Err(REJECT.into());
        }
        let count = role.count(p)?;
        let batch_id = fresh_seed();
        let mut prg = Prg::new(&fresh_seed(), 0);
        let mut raw_tapes: [RPoly; 2] = std::array::from_fn(|_| RPoly(Vec::new()));
        for raw in &mut raw_tapes {
            for prime in &p.ring.ms {
                let mut vals = zeros::<u64>(count)?;
                for x in &mut vals {
                    *x = prg.below(prime.p);
                }
                raw.0.push(vals);
            }
        }
        Ok(Self {
            p,
            index,
            id,
            role,
            count,
            holder,
            batch_id,
            raw_tapes,
        })
    }

    pub fn ballot(p: &'a Params, slot: usize, id: u64, corrupt: usize) -> Result<Self, String> {
        Self::new(p, slot, id, Role::Ballot, corrupt)
    }

    pub fn mix(
        p: &'a Params,
        stage: usize,
        id: u64,
        rows: usize,
        corrupt: usize,
    ) -> Result<Self, String> {
        Self::new(p, stage, id, Role::Mix(rows), corrupt)
    }

    pub fn observed(&self) -> (&Seed, &[RPoly; 2]) {
        (&self.batch_id, &self.raw_tapes)
    }

    fn public_input(self, scope: &Digest) -> Result<(MaskedInput, CorruptBitView), String> {
        let mut packed = zeros::<u8>(self.count.div_ceil(8))?;
        let mut online = Prg::new(&fresh_seed(), 0);
        for part in packed.chunks_mut(8) {
            let word = online.u64().to_le_bytes();
            part.copy_from_slice(&word[..part.len()]);
        }
        clear_tail(&mut packed, self.count);
        let binding = self.role.binding(
            self.p,
            scope,
            self.index,
            self.id,
            &self.batch_id,
            self.count,
        );
        let input = MaskedInput {
            batch_id: self.batch_id,
            binding,
            bit_count: self.count,
            packed,
        };
        let state = CorruptBitView {
            holder: self.holder,
            batch_id: self.batch_id,
            binding,
            raw_tapes: self.raw_tapes,
        };
        Ok((input, state))
    }

    pub fn ballot_prefix(
        self,
        scope: &Digest,
    ) -> Result<(MaskedInput, CorruptBitView, [BallotPiece; 2]), String> {
        if !matches!(self.role, Role::Ballot) {
            return Err(REJECT.into());
        }
        let p = self.p;
        let (public, view) = self.public_input(scope)?;
        let holdings = std::array::from_fn(|i| {
            LocalBits::new(p, &view.raw_tapes[i], &public, held_piece(view.holder, i)).ballot()
        });
        Ok((public, view, holdings))
    }

    pub fn mix_prefix(
        self,
        scope: &Digest,
    ) -> Result<(MaskedInput, CorruptBitView, [MixPiece; 2]), String> {
        let Role::Mix(rows) = self.role else {
            return Err(REJECT.into());
        };
        let p = self.p;
        let (public, view) = self.public_input(scope)?;
        let holdings = std::array::from_fn(|i| {
            LocalBits::new(p, &view.raw_tapes[i], &public, held_piece(view.holder, i)).mix(rows)
        });
        Ok((public, view, holdings))
    }
}

/// Fresh honest-ballot prefix simulation. Only public scope and corrupt
/// trustee identity are inputs.
pub fn simulate_ballot_prefix(
    p: &Params,
    scope: &Digest,
    slot: usize,
    id: u64,
    corrupt: usize,
) -> Result<(MaskedInput, CorruptBitView, [BallotPiece; 2]), String> {
    SimulatedOffline::ballot(p, slot, id, corrupt)?.ballot_prefix(scope)
}

/// Fresh honest-mix prefix simulation, independent of the permutation and
/// rerandomizers, including the marked rows in the anonymity hybrids.
pub fn simulate_mix_prefix(
    p: &Params,
    scope: &Digest,
    stage: usize,
    id: u64,
    rows: usize,
    corrupt: usize,
) -> Result<(MaskedInput, CorruptBitView, [MixPiece; 2]), String> {
    SimulatedOffline::mix(p, stage, id, rows, corrupt)?.mix_prefix(scope)
}

impl HolderMasks {
    fn owns(&self, input: &MaskedInput) -> Result<(), String> {
        if self.batch_id != input.batch_id || self.binding != input.binding {
            return Err(REJECT.into());
        }
        Ok(())
    }

    pub fn ballot(
        self,
        p: &Params,
        scope: &Digest,
        slot: usize,
        id: u64,
        input: &MaskedInput,
    ) -> Result<[[BallotPiece; 2]; 3], String> {
        input.validate_ballot(p, scope, slot, id)?;
        self.owns(input)?;
        Ok(std::array::from_fn(|piece| {
            std::array::from_fn(|copy| {
                LocalBits::new(p, &self.shares[piece][copy], input, piece).ballot()
            })
        }))
    }

    pub fn mix(
        self,
        p: &Params,
        scope: &Digest,
        stage: usize,
        id: u64,
        rows: usize,
        input: &MaskedInput,
    ) -> Result<[[MixPiece; 2]; 3], String> {
        input.validate_mix(p, scope, stage, id, rows)?;
        self.owns(input)?;
        Ok(std::array::from_fn(|piece| {
            std::array::from_fn(|copy| {
                LocalBits::new(p, &self.shares[piece][copy], input, piece).mix(rows)
            })
        }))
    }
}

/// One holder uses one local copy. With e = 0 its bit share stays a_j. With
/// e = 1 it becomes -a_j, and piece zero alone adds the public constant 1.
struct LocalBits<'a> {
    p: &'a Params,
    masks: &'a RPoly,
    input: &'a MaskedInput,
    first_piece: bool,
    position: usize,
}

impl<'a> LocalBits<'a> {
    fn new(p: &'a Params, masks: &'a RPoly, input: &'a MaskedInput, piece: usize) -> Self {
        Self {
            p,
            masks,
            input,
            first_piece: piece == 0,
            position: 0,
        }
    }

    fn ballot(mut self) -> BallotPiece {
        let n = self.p.cfg.n;
        let ell = self.p.cfg.ell;
        let r = self.coefficients(n, n, &[1, 1], 1);
        let e1 = self.coefficients(n, n, &[1, 2, 4, 1], 4);
        let e2 = self.coefficients(n, n, &[1, 2, 4, 1], 4);
        let m = self.coefficients(ell, n, &[1, 2, 4, 8, 16, 32, 64, 128, 1], 0);
        debug_assert_eq!(self.position, self.input.bit_count);
        BallotPiece { r, e1, e2, m }
    }

    fn mix(mut self, row_count: usize) -> MixPiece {
        let n = self.p.cfg.n;
        let ell = self.p.cfg.ell;
        let mut rows = Vec::with_capacity(row_count);
        for _ in 0..row_count {
            let weights = self.coefficients(row_count, row_count, &[1], 0);
            let r = self.coefficients(n, n, &[1, 1], 1);
            let e1 = self.coefficients(n, n, &[1, 2, 4, 1], 4);
            let e2 = self.coefficients(ell, ell, &[1, 2, 4, 1], 4);
            rows.push(MixRowPiece { weights, r, e1, e2 });
        }
        debug_assert_eq!(self.position, self.input.bit_count);
        MixPiece { rows }
    }
    fn coefficients(
        &mut self,
        private_len: usize,
        padded_len: usize,
        weights: &[u64],
        subtract: u64,
    ) -> RPoly {
        let mut out = self.p.ring.zero(padded_len);
        for (level, prime) in self.p.ring.ms.iter().enumerate() {
            let q = prime.p;
            let start = if self.first_piece {
                u128::from(q - subtract)
            } else {
                0
            };
            let mask_words = &self.masks.0[level];
            for j in 0..private_len {
                let offset = self.position + j * weights.len();
                let mut sum = start;
                for (k, &weight) in weights.iter().enumerate() {
                    let a = mask_words[offset + k];
                    let bit = get_bit(&self.input.packed, offset + k);
                    let value = if bit == 0 {
                        a
                    } else {
                        q - a + u64::from(self.first_piece)
                    };
                    sum += u128::from(weight) * u128::from(value);
                }
                out.0[level][j] = (sum % u128::from(q)) as u64;
            }
        }
        self.position += private_len * weights.len();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Config;
    use std::collections::BTreeMap;

    #[test]
    fn preprocessed_view_survives_adaptive_statement_binding() {
        let p = Params::new(Config::toy());
        let simulate = SimulatedOffline::mix(&p, 0, 9, 3, 1).unwrap();
        let (ticket, tapes) = simulate.observed();
        let word = tapes[0].0[0][0];
        let old_ticket = *ticket;
        let mut bind = Hasher::new("pqmix/v2/test-adaptive-scope");
        bind.bytes(ticket).u64(word);
        let scope = bind.finish();
        let (public, state, held) = simulate.mix_prefix(&scope).unwrap();
        assert_eq!(old_ticket, public.batch_id);
        assert_eq!(state.raw_tapes[0].0[0][0], word);
        assert_eq!(held[0].rows.len(), 3);
        assert!(public.validate_mix(&p, &scope, 0, 9, 3).is_ok());
    }

    #[test]
    fn exhaustive_one_bit_corrupt_prefix_has_identical_law() {
        let q = 5u16;
        for excluded in 0..3 {
            let histogram = |value: u8| {
                let mut hist = BTreeMap::new();
                for a in [0u8, 1] {
                    for s0 in 0..q {
                        for s1 in 0..q {
                            let s = [s0, s1, (2 * q + u16::from(a) - s0 - s1) % q];
                            let observed: Vec<_> = s
                                .into_iter()
                                .enumerate()
                                .filter(|(piece, _)| *piece != excluded)
                                .map(|(_, s)| s)
                                .collect();
                            *hist.entry((value ^ a, observed)).or_insert(0) += 1;
                        }
                    }
                }
                hist
            };
            assert_eq!(histogram(0), histogram(1));
            assert!(histogram(0).values().all(|&multiplicity| multiplicity == 1));
        }
    }

    #[test]
    fn arbitrary_bit_submission_obeys_all_component_bounds() {
        let p = Params::new(Config::toy());
        let scope = [45; crate::hash::DIGEST_LEN];
        for (bit, expected) in [(0, [-1i64, -4, -4, 0]), (1, [1, 4, 4, 256])] {
            let (app, holders) = PrivateInput::ballot(&p, &scope, 0, 19).unwrap().split();
            let count = app.count;
            let public = app.mask_bits(&vec![bit; count]).unwrap();
            let shares = holders.ballot(&p, &scope, 0, 19, &public).unwrap();
            for group in &shares {
                assert!(group[0] == group[1]);
            }
            assert!(public.validate_ballot(&p, &scope, 1, 19).is_err());
            for (level, prime) in p.ring.ms.iter().enumerate() {
                for (k, want) in expected.into_iter().enumerate() {
                    for coeff in 0..p.cfg.n {
                        let total: u128 = shares
                            .iter()
                            .map(|part| {
                                let poly = match k {
                                    0 => &part[0].r,
                                    1 => &part[0].e1,
                                    2 => &part[0].e2,
                                    _ => &part[0].m,
                                };
                                u128::from(poly.0[level][coeff])
                            })
                            .sum();
                        let expected = if k == 3 && coeff >= p.cfg.ell {
                            0
                        } else {
                            want
                        };
                        assert_eq!(
                            (total % u128::from(prime.p)) as i64,
                            expected.rem_euclid(prime.p as i64)
                        );
                    }
                }
            }
        }
    }
}
