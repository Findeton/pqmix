//! Exact masked opening of doubled pqmix phases on one authenticated synthetic board.
//!
//! A trusted local dealer supplies replicated shares for three trustees. The caller's
//! authentication gate runs on both holders' independently computed messages before
//! the next stage. The arithmetic checker alone authenticates no participant.

use crate::dkg::{self, DkgPublic, TrusteeKey};
use crate::hash::{Digest, Hasher};
use crate::params::Params;
use crate::pke::{list_digest, Ct};
use crate::sample::{fresh_seed, Prg, Seed};
use num_bigint::{BigInt, BigUint};
use num_traits::ToPrimitive;
use std::array;

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stage {
    Phase,
    Round,
}

/// The third coordinate is an additive share modulo t of a secret bit.
#[derive(Clone, PartialEq, Eq)]
pub struct MaskShare {
    pub r: BigUint,
    pub floor: u64,
    pub carry: u64,
}

/// State of a single recipient. The missing piece is indexed by this trustee.
#[derive(Clone, PartialEq, Eq)]
pub struct CorruptMaskView {
    pub trustee: usize,
    pub context: Digest,
    pub batch_id: Seed,
    pub pieces: [Option<Vec<MaskShare>>; 3],
}

/// Input-independent trustee packages from the synthetic offline dealer.
/// Moving this non-Clone object into bind spends it for a single final list.
pub struct OfflineOpening {
    profile: Digest,
    batch_id: Seed,
    recipients: [[Option<Vec<MaskShare>>; 3]; 3],
}

/// Session-bound trustee packages. Consumed even if an opening aborts.
pub struct PreparedMasks {
    context: Digest,
    batch_id: Seed,
    views: [CorruptMaskView; 3],
}

impl PreparedMasks {
    /// For synthetic corruption-view comparisons. This copies only one party's shares.
    pub fn corrupt_view(&self, trustee: usize) -> Result<CorruptMaskView> {
        self.views.get(trustee).cloned().ok_or_else(|| "invalid trustee".into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotOpening {
    pub y: BigUint,
    pub nearest: bool,
    pub label: u64,
}

/// Piece i is broadcast by owners[i] and checked by both of its holders. Each
/// vector is in row-major coefficient order under the fixed context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub context: Digest,
    pub batch_id: Seed,
    pub owners: [usize; 3],
    pub phase_pieces: [Vec<BigUint>; 3],
    pub round_pieces: [Vec<u64>; 3],
    pub rows: Vec<Vec<SlotOpening>>,
}

fn holders(piece: usize) -> [usize; 2] {
    const HOLDERS: [[usize; 2]; 3] = [[1, 2], [0, 2], [0, 1]];
    HOLDERS[piece]
}

struct Binding {
    profile: Digest,
    digest: Digest,
    batch_id: Seed,
    owners: [usize; 3],
    slots: usize,
}

fn offline_profile(p: &Params, rows: usize) -> Result<(Digest, usize)> {
    let c = &p.cfg;
    if c.trustees != 3 || c.threshold != 2 || c.t != 257 || c.ell == 0 || rows == 0 || rows > c.n_max {
        return Err("invalid v2 two-of-three preprocessing profile or ballot count".into());
    }
    let slots = rows.checked_mul(c.ell).ok_or("opening slot count overflow")?;
    // W covers the old partial-error allowance. Zero such errors leaves a
    // conservative clean-phase bound, including the wrap to integer grid t.
    let q = &p.ring.q;
    if (&p.worst_total + q % c.t) * (4 * c.t) >= *q {
        return Err("profile does not establish the quarter-unit rounding margin".into());
    }
    let mut h = Hasher::new("pqmix/v2/preprocessing-profile");
    h.u64s(&[
        c.n as u64,
        c.ell as u64,
        c.t,
        c.be as u64,
        c.n_max as u64,
        c.trustees as u64,
        c.threshold as u64,
        c.mixers as u64,
        u64::from(c.lambda_stat),
        c.nu as u64,
        c.k as u64,
        c.r as u64,
        c.td as u64,
        c.rd as u64,
        rows as u64,
        p.inv2_t,
    ])
    .bytes(&q.to_bytes_le())
    .bytes(&p.delta.to_bytes_le())
    .bytes(&p.worst_total.to_bytes_le());
    h.u64s(&p.ring.ms.iter().map(|prime| prime.p).collect::<Vec<_>>());
    Ok((h.finish(), slots))
}

fn bind(p: &Params, board: &Digest, dkg: &DkgPublic, quorum: &[usize], cts: &[Ct], batch_id: &Seed) -> Result<Binding> {
    let (profile, slots) = offline_profile(p, cts.len())?;
    if !dkg::quorum_ok(p, quorum) {
        return Err("v2 requires two distinct sorted quorum members".into());
    }
    if dkg.subsets.len() != 3
        || dkg.b_sub.len() != 3
        || dkg.subsets.iter().enumerate().any(|(i, sub)| sub.as_slice() != [i])
    {
        return Err("unexpected replicated setup layout".into());
    }
    if cts.iter().any(|ct| !ct.shape_ok(p)) {
        return Err("invalid final ciphertext list".into());
    }
    let owners = dkg::assign(&dkg.subsets, quorum)
        .ok_or("incomplete quorum")?
        .try_into()
        .map_err(|_| "invalid piece count")?;
    let mut h = Hasher::new("pqmix/v2/opening-context");
    h.bytes(board)
        .bytes(&profile)
        .bytes(batch_id)
        .bytes(&dkg.pk.digest)
        .bytes(&list_digest(cts));
    for &id in quorum {
        h.u64(id as u64);
    }
    Ok(Binding {
        profile,
        digest: h.finish(),
        batch_id: *batch_id,
        owners,
        slots,
    })
}

fn empty_pieces(trustee: usize, slots: usize) -> [Option<Vec<MaskShare>>; 3] {
    array::from_fn(|piece| (piece != trustee).then(|| Vec::with_capacity(slots)))
}

fn empty_view(trustee: usize, binding: &Binding) -> CorruptMaskView {
    CorruptMaskView {
        trustee,
        context: binding.digest,
        batch_id: binding.batch_id,
        pieces: empty_pieces(trustee, binding.slots),
    }
}

fn uniform_q(prg: &mut Prg, q: &BigUint) -> BigUint {
    // The CRT modulus is odd, so shifting a uniform centered interval spans Z_q exactly.
    let radius = (q - 1u32) >> 1usize;
    (prg.big_box(&radius) + BigInt::from(radius))
        .to_biguint()
        .expect("nonnegative sample")
}

fn floor_and_carry(z: &BigUint, t: u64, q: &BigUint) -> (u64, u64) {
    let scaled = z * t;
    let floor = (&scaled / q).to_u64().expect("canonical z gives floor below t");
    let carry = u64::from((scaled % q) * 2u32 >= *q);
    (floor, carry)
}

fn nearest(y: &BigUint, t: u64, q: &BigUint) -> bool {
    let position = (y * t % q) * 4u32;
    position < *q || position > q * 3u32
}

fn rounded(z: &BigUint, choose_nearest: bool, t: u64, q: &BigUint) -> u64 {
    let (floor, carry) = floor_and_carry(z, t, q);
    (floor + u64::from(choose_nearest) * carry) % t
}

/// The dealer needs the configuration and planned ballot count only. Neither
/// its call nor any rejection sampler takes a board, public key, or ciphertext.
pub fn precompute(p: &Params, rows: usize) -> Result<OfflineOpening> {
    let (profile, slots) = offline_profile(p, rows)?;
    let batch_id = fresh_seed();
    let mut recipients = array::from_fn(|id| empty_pieces(id, slots));
    let t = p.cfg.t;
    let q = &p.ring.q;
    let mut prg = Prg::new(&fresh_seed(), 0);
    for _ in 0..slots {
        let rs: [BigUint; 3] = array::from_fn(|_| uniform_q(&mut prg, q));
        let r = (&rs[0] + &rs[1] + &rs[2]) % q;
        let (floor, carry) = floor_and_carry(&r, t, q);
        let mut split = |value: u64| {
            let (first, second) = (prg.below(t), prg.below(t));
            [first, second, (value + 2 * t - first - second) % t]
        };
        let floors = split(floor);
        let carries = split(carry);
        for (piece, r) in rs.into_iter().enumerate() {
            let share = MaskShare {
                r,
                floor: floors[piece],
                carry: carries[piece],
            };
            for id in holders(piece) {
                recipients[id][piece].as_mut().unwrap().push(share.clone());
            }
        }
    }
    Ok(OfflineOpening {
        profile,
        batch_id,
        recipients,
    })
}

impl OfflineOpening {
    /// Deterministic public handoff. It moves each private trustee package
    /// intact, without drawing coins, reconstructing masks, or contacting the dealer.
    pub fn bind(
        self,
        p: &Params,
        board: &Digest,
        dkg: &DkgPublic,
        quorum: &[usize],
        cts: &[Ct],
    ) -> Result<PreparedMasks> {
        let binding = bind(p, board, dkg, quorum, cts, &self.batch_id)?;
        if self.profile != binding.profile {
            return Err("offline mask batch has a different parameter profile or row count".into());
        }
        let attach = |trustee, pieces| CorruptMaskView {
            trustee,
            pieces,
            context: binding.digest,
            batch_id: self.batch_id,
        };
        let [p0, p1, p2] = self.recipients;
        Ok(PreparedMasks {
            context: binding.digest,
            batch_id: self.batch_id,
            views: [attach(0, p0), attach(1, p1), attach(2, p2)],
        })
    }
}

/// One-call convenience entry point for callers that already have a final list.
pub fn prepare(p: &Params, board: &Digest, dkg: &DkgPublic, quorum: &[usize], cts: &[Ct]) -> Result<PreparedMasks> {
    precompute(p, cts.len())?.bind(p, board, dkg, quorum, cts)
}

fn phase_digest(context: &Digest, piece: usize, values: &[BigUint]) -> Digest {
    let mut h = Hasher::new("pqmix/v2/masked-piece");
    h.bytes(context).u64(piece as u64).u64(values.len() as u64);
    for v in values {
        h.bytes(&v.to_bytes_le());
    }
    h.finish()
}

fn phase_root(context: &Digest, digests: &[Digest; 3]) -> Digest {
    let mut h = Hasher::new("pqmix/v2/approved-phase");
    h.bytes(context);
    for d in digests {
        h.bytes(d);
    }
    h.finish()
}

fn round_digest(root: &Digest, piece: usize, values: &[u64]) -> Digest {
    let mut h = Hasher::new("pqmix/v2/selected-piece");
    h.bytes(root).u64(piece as u64).u64s(values);
    h.finish()
}

impl Opening {
    /// Canonical payloads for external holder signatures. Round payloads bind
    /// all phase contributions, which determine every public rounding choice.
    pub fn attestation_digests(&self, stage: Stage) -> [Digest; 3] {
        let first = array::from_fn(|j| phase_digest(&self.context, j, &self.phase_pieces[j]));
        match stage {
            Stage::Phase => first,
            Stage::Round => {
                let root = phase_root(&self.context, &first);
                array::from_fn(|j| round_digest(&root, j, &self.round_pieces[j]))
            }
        }
    }
}

fn local_phase(
    p: &Params,
    dkg: &DkgPublic,
    key: &TrusteeKey,
    masks: &[MaskShare],
    piece: usize,
    cts: &[Ct],
) -> Result<Vec<BigUint>> {
    let (s, e) = key
        .pieces
        .get(piece)
        .and_then(Option::as_ref)
        .ok_or("missing replicated key opening")?;
    if s.len() != p.cfg.n
        || e.len() != p.cfg.n
        || s.iter().any(|x| !(-2..=2).contains(x))
        || e.iter().any(|x| !(-2 * p.cfg.be..=2 * p.cfg.be).contains(x))
        || dkg::key_image(p, &dkg.pk.a, s, e) != dkg.b_sub[piece]
    {
        return Err("holder's bounded opening does not match the pinned setup piece".into());
    }
    let ring = &p.ring;
    let mut s_ntt = ring.from_i64(s);
    ring.ntt(&mut s_ntt);
    let factor = ring.fix(s_ntt);
    let mut out = Vec::with_capacity(masks.len());
    for (row, ct) in cts.iter().enumerate() {
        let mut prod = ring.mul_fixed(&factor, &ct.u);
        ring.intt(&mut prod);
        ring.double(&mut prod);
        for slot in 0..p.cfg.ell {
            let mask = &masks[row * p.cfg.ell + slot].r;
            out.push((&ring.q + mask - ring.lift(&prod, slot)) % &ring.q);
        }
    }
    Ok(out)
}

fn public_y(p: &Params, cts: &[Ct], phase: &[Vec<BigUint>; 3]) -> Vec<BigUint> {
    let mut y = Vec::with_capacity(cts.len() * p.cfg.ell);
    for ct in cts {
        for j in 0..p.cfg.ell {
            let i = y.len();
            let v = p.ring.lift(&ct.v, j) * 2u32;
            y.push((v + &phase[0][i] + &phase[1][i] + &phase[2][i]) % &p.ring.q);
        }
    }
    y
}

fn selected_shares(t: u64, masks: &[MaskShare], choices: &[bool]) -> Vec<u64> {
    masks
        .iter()
        .zip(choices)
        .map(|(m, &b)| (m.floor + u64::from(b) * m.carry) % t)
        .collect()
}

fn decoded_rows(p: &Params, all_y: Vec<BigUint>, round: &[Vec<u64>; 3]) -> Vec<Vec<SlotOpening>> {
    let t = p.cfg.t;
    let mut rows: Vec<Vec<SlotOpening>> = (0..all_y.len() / p.cfg.ell)
        .map(|_| Vec::with_capacity(p.cfg.ell))
        .collect();
    for (i, y) in all_y.into_iter().enumerate() {
        let nearest = nearest(&y, t, &p.ring.q);
        let qy = rounded(&y, nearest, t, &p.ring.q);
        let qr = (round[0][i] + round[1][i] + round[2][i]) % t;
        let label = (qy + t - qr) * p.inv2_t % t;
        rows[i / p.cfg.ell].push(SlotOpening { y, nearest, label });
    }
    rows
}

/// Internal equality check followed by the caller's independent authentication barrier.
fn gate(
    stage: Stage,
    messages: &[[Digest; 2]; 3],
    authenticate: &mut impl FnMut(Stage, &[[Digest; 2]; 3]) -> Result<()>,
) -> Result<()> {
    if messages.iter().any(|pair| pair[0] != pair[1]) {
        return Err("replicated holders disagree; opening aborted".into());
    }
    authenticate(stage, messages)
}

pub fn open_attested(
    p: &Params,
    board: &Digest,
    dkg: &DkgPublic,
    keys: &[TrusteeKey],
    quorum: &[usize],
    cts: &[Ct],
    masks: PreparedMasks,
    mut authenticate: impl FnMut(Stage, &[[Digest; 2]; 3]) -> Result<()>,
) -> Result<Opening> {
    let binding = bind(p, board, dkg, quorum, cts, &masks.batch_id)?;
    if masks.context != binding.digest || keys.len() != 3 || keys.iter().enumerate().any(|(id, k)| k.index != id) {
        return Err("mask batch or trustee keys do not match this opening session".into());
    }
    let mut phase_pieces: [Vec<BigUint>; 3] = Default::default();
    let mut commitments = [[[0; crate::hash::DIGEST_LEN]; 2]; 3];
    for piece in 0..3 {
        for (j, id) in holders(piece).into_iter().enumerate() {
            let shares = masks.views[id].pieces[piece].as_ref().unwrap();
            let phase = local_phase(p, dkg, &keys[id], shares, piece, cts)?;
            commitments[piece][j] = phase_digest(&binding.digest, piece, &phase);
            if id == binding.owners[piece] {
                phase_pieces[piece] = phase;
            }
        }
    }
    gate(Stage::Phase, &commitments, &mut authenticate)?;
    let root = phase_root(&binding.digest, &commitments.map(|pair| pair[0]));
    let y = public_y(p, cts, &phase_pieces);
    let choices: Vec<_> = y.iter().map(|z| nearest(z, p.cfg.t, &p.ring.q)).collect();
    let mut round_pieces: [Vec<u64>; 3] = Default::default();
    for piece in 0..3 {
        for (j, id) in holders(piece).into_iter().enumerate() {
            let shares = masks.views[id].pieces[piece].as_ref().unwrap();
            let round = selected_shares(p.cfg.t, shares, &choices);
            commitments[piece][j] = round_digest(&root, piece, &round);
            if id == binding.owners[piece] {
                round_pieces[piece] = round;
            }
        }
    }
    gate(Stage::Round, &commitments, &mut authenticate)?;
    let rows = decoded_rows(p, y, &round_pieces);
    Ok(Opening {
        context: binding.digest,
        batch_id: binding.batch_id,
        owners: binding.owners,
        phase_pieces,
        round_pieces,
        rows,
    })
}

/// Positive path with local holder equality checks. Public provenance requires the attested entry point.
pub fn open(
    p: &Params,
    board: &Digest,
    dkg: &DkgPublic,
    keys: &[TrusteeKey],
    quorum: &[usize],
    cts: &[Ct],
    masks: PreparedMasks,
) -> Result<Opening> {
    open_attested(p, board, dkg, keys, quorum, cts, masks, |_, _| Ok(()))
}

/// Checks typed canonical public messages, board/final-list binding and decoded labels.
/// The caller verifies the required two external attestations per piece per stage.
pub fn check_public(
    p: &Params,
    board: &Digest,
    dkg: &DkgPublic,
    quorum: &[usize],
    cts: &[Ct],
    opening: &Opening,
) -> Result<Vec<Vec<u64>>> {
    let binding = bind(p, board, dkg, quorum, cts, &opening.batch_id)?;
    if binding.digest != opening.context
        || opening.owners != binding.owners
        || opening
            .phase_pieces
            .iter()
            .any(|v| v.len() != binding.slots || v.iter().any(|x| x >= &p.ring.q))
        || opening
            .round_pieces
            .iter()
            .any(|v| v.len() != binding.slots || v.iter().any(|&x| x >= p.cfg.t))
    {
        return Err("incorrect opening context, assignment, shape or representative".into());
    }
    let rows = decoded_rows(p, public_y(p, cts, &opening.phase_pieces), &opening.round_pieces);
    if rows != opening.rows {
        return Err("public opening records disagree with the two-grid decoding".into());
    }
    Ok(rows
        .into_iter()
        .map(|r| r.into_iter().map(|x| x.label).collect())
        .collect())
}

/// Simulates a public transcript conditioned on particular public uniform y draws.
/// The only private inputs are one trustee's own DKG and preprocessing views.
pub fn simulate_at(
    p: &Params,
    board: &Digest,
    dkg: &DkgPublic,
    key: &TrusteeKey,
    quorum: &[usize],
    cts: &[Ct],
    view: &CorruptMaskView,
    labels: &[Vec<u64>],
    y: &[Vec<BigUint>],
) -> Result<Opening> {
    let binding = bind(p, board, dkg, quorum, cts, &view.batch_id)?;
    let c = key.index;
    if c >= 3
        || view.trustee != c
        || view.context != binding.digest
        || view.pieces[c].is_some()
        || labels.len() != cts.len()
        || y.len() != cts.len()
        || labels
            .iter()
            .any(|r| r.len() != p.cfg.ell || r.iter().any(|&x| x >= p.cfg.t))
        || y.iter()
            .any(|r| r.len() != p.cfg.ell || r.iter().any(|x| x >= &p.ring.q))
    {
        return Err("invalid simulator inputs or corruption view".into());
    }
    let visible = holders(c);
    let q = &p.ring.q;
    let t = p.cfg.t;
    let mut phase_pieces: [Vec<BigUint>; 3] = Default::default();
    let mut round_pieces: [Vec<u64>; 3] = Default::default();
    let choices: Vec<_> = y.iter().flatten().map(|z| nearest(z, t, q)).collect();
    for piece in visible {
        let shares = view.pieces[piece].as_ref().ok_or("missing visible mask pieces")?;
        if shares.len() != binding.slots || shares.iter().any(|m| &m.r >= q || m.floor >= t || m.carry >= t) {
            return Err("invalid visible mask shares".into());
        }
        phase_pieces[piece] = local_phase(p, dkg, key, shares, piece, cts)?;
        round_pieces[piece] = selected_shares(t, shares, &choices);
    }
    let [a, b] = visible;
    for (row, ct) in cts.iter().enumerate() {
        for slot in 0..p.cfg.ell {
            let i = row * p.cfg.ell + slot;
            let z = &y[row][slot];
            let known = (p.ring.lift(&ct.v, slot) * 2u32 + &phase_pieces[a][i] + &phase_pieces[b][i]) % q;
            let last_phase = (q + z - known) % q;
            phase_pieces[c].push(last_phase);
            let known = (2 * labels[row][slot] + round_pieces[a][i] + round_pieces[b][i]) % t;
            let last_round = (rounded(z, choices[i], t, q) + t - known) % t;
            round_pieces[c].push(last_round);
        }
    }
    let rows = decoded_rows(p, y.iter().flatten().cloned().collect(), &round_pieces);
    Ok(Opening {
        context: binding.digest,
        batch_id: binding.batch_id,
        owners: binding.owners,
        phase_pieces,
        round_pieces,
        rows,
    })
}

/// Samples both the corrupt dealer view and all public messages from the
/// allowed inputs. In the proof these exact rejection samplers have ideal coins;
/// the runnable demonstration uses fresh private ChaCha20 streams.
pub fn simulate(
    p: &Params,
    board: &Digest,
    dkg: &DkgPublic,
    key: &TrusteeKey,
    quorum: &[usize],
    cts: &[Ct],
    labels: &[Vec<u64>],
) -> Result<(CorruptMaskView, Opening)> {
    let binding = bind(p, board, dkg, quorum, cts, &fresh_seed())?;
    if key.index >= 3 {
        return Err("unknown corrupt trustee".into());
    }
    let mut prg = Prg::new(&fresh_seed(), 0);
    let mut view = empty_view(key.index, &binding);
    for shares in view.pieces.iter_mut().flatten() {
        for _ in 0..binding.slots {
            shares.push(MaskShare {
                r: uniform_q(&mut prg, &p.ring.q),
                floor: prg.below(p.cfg.t),
                carry: prg.below(p.cfg.t),
            });
        }
    }
    let y = (0..cts.len())
        .map(|_| (0..p.cfg.ell).map(|_| uniform_q(&mut prg, &p.ring.q)).collect())
        .collect::<Vec<_>>();
    let transcript = simulate_at(p, board, dkg, key, quorum, cts, &view, labels, &y)?;
    Ok((view, transcript))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Config;
    use crate::pke::{self, PublicKey, Rand};

    #[test]
    fn both_rounding_rules_cover_an_odd_composite_ring() {
        let modulus = 65_u64;
        let q = BigUint::from(modulus);
        let t = 7_u64;
        let mut counts = [0usize; 2];
        for x in 0..modulus {
            // Integer nearest grid index, including its cyclic representative t.
            let j = (2 * t * x + modulus) / (2 * modulus);
            if 4 * (t * x).abs_diff(j * modulus) >= modulus {
                continue;
            }
            for r in 0..modulus {
                let y = BigUint::from((x + r) % modulus);
                let b = nearest(&y, t, &q);
                counts[usize::from(b)] += 1;
                let result = (rounded(&y, b, t, &q) + t - rounded(&r.into(), b, t, &q)) % t;
                assert_eq!(result, j % t);
            }
        }
        assert!(counts.iter().all(|&n| n > 0));
    }

    fn fixture(p: &Params, pk: &PublicKey) -> (Vec<Ct>, Vec<Vec<u64>>) {
        let mut prg = Prg::new(&[81; 32], 0);
        let labels: Vec<Vec<u64>> = (0..2)
            .map(|r| (0..p.cfg.ell).map(|j| (256 + r + 3 * j) as u64 % p.cfg.t).collect())
            .collect();
        let cts = labels
            .iter()
            .map(|label| {
                let mut ct = pke::enc0(p, pk, &Rand::sample(p, &mut prg));
                let coeffs: Vec<_> = label.iter().map(|&m| m as i64).collect();
                let mut message = p.ring.from_i64(&coeffs);
                p.ring.scale(&mut message, &p.delta_res);
                p.ring.add_assign(&mut ct.v, &message);
                ct
            })
            .collect();
        (cts, labels)
    }

    #[test]
    fn checks_all_quorums_and_all_one_trustee_views() {
        let p = Params::new(Config::toy());
        let quorums = [[0, 1], [0, 2], [1, 2]];
        let offline = quorums.map(|_| precompute(&p, 2).unwrap());
        let (dkg, keys) = dkg::run(&p);
        let (cts, labels) = fixture(&p, &dkg.pk);
        let board = [71; crate::hash::DIGEST_LEN];
        for (quorum, package) in quorums.into_iter().zip(offline) {
            let masks = package.bind(&p, &board, &dkg, &quorum, &cts).unwrap();
            let views: Vec<_> = (0..3).map(|c| masks.corrupt_view(c).unwrap()).collect();
            let mut gates = Vec::new();
            let actual = open_attested(&p, &board, &dkg, &keys, &quorum, &cts, masks, |s, digests| {
                assert!(digests.iter().all(|pair| pair[0] == pair[1]));
                gates.push((s, digests.map(|pair| pair[0])));
                Ok(())
            })
            .unwrap();
            assert_eq!(
                gates,
                vec![
                    (Stage::Phase, actual.attestation_digests(Stage::Phase)),
                    (Stage::Round, actual.attestation_digests(Stage::Round))
                ]
            );
            assert_eq!(check_public(&p, &board, &dkg, &quorum, &cts, &actual).unwrap(), labels);
            let y: Vec<_> = actual
                .rows
                .iter()
                .map(|r| r.iter().map(|s| s.y.clone()).collect())
                .collect();
            for c in 0..3 {
                let coupled = simulate_at(&p, &board, &dkg, &keys[c], &quorum, &cts, &views[c], &labels, &y).unwrap();
                assert_eq!(coupled, actual);
                let (_, independent) = simulate(&p, &board, &dkg, &keys[c], &quorum, &cts, &labels).unwrap();
                assert_eq!(
                    check_public(&p, &board, &dkg, &quorum, &cts, &independent).unwrap(),
                    labels
                );
            }
        }
    }

    #[test]
    fn offline_packages_are_bound_to_the_full_profile_and_row_count() {
        let p = Params::new(Config::toy());
        let wrong_shape = precompute(&p, 1).unwrap();
        let wrong_profile = precompute(&p, 2).unwrap();
        let (dkg, _) = dkg::run(&p);
        let (cts, _) = fixture(&p, &dkg.pk);
        let board = [44; crate::hash::DIGEST_LEN];
        assert!(wrong_shape.bind(&p, &board, &dkg, &[0, 1], &cts).is_err());
        let mut other = Config::toy();
        other.nu += 1;
        let other = Params::new(other);
        let (other_dkg, _) = dkg::run(&other);
        let (other_cts, _) = fixture(&other, &other_dkg.pk);
        let result = wrong_profile.bind(&other, &board, &other_dkg, &[0, 1], &other_cts);
        assert_eq!(
            result.err().as_deref(),
            Some("offline mask batch has a different parameter profile or row count")
        );
    }

    #[test]
    fn phase_gate_precedes_selected_releases() {
        let p = Params::new(Config::toy());
        let (dkg, keys) = dkg::run(&p);
        let (cts, _) = fixture(&p, &dkg.pk);
        let board = [13; crate::hash::DIGEST_LEN];
        let quorum = [1, 2];
        let masks = prepare(&p, &board, &dkg, &quorum, &cts).unwrap();
        let mut called = Vec::new();
        let result = open_attested(&p, &board, &dkg, &keys, &quorum, &cts, masks, |s, _| {
            called.push(s);
            Err("synthetic phase abort".into())
        });
        assert!(result.is_err());
        assert_eq!(called, vec![Stage::Phase]);
    }
}
