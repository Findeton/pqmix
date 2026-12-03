//! Public, typed verification of the v2 profiles. The caller retains the board and role-key anchors.
use crate::ballot::{self, Ballot};
use crate::dkg::{self, DkgPublic};
use crate::hash::{Digest, Hasher};
use crate::params::Params;
use crate::pke::Ct;
use crate::sample::Seed;
use crate::shuffle::{self, ShuffleProof};
use crate::v2_auth::{OpeningCertificate, PublicRoster};
use crate::v2_open::{self, Opening};
use crate::v2_replicated::{CheckCertificate, Request};
use crate::v2_sign::Signature;
use crate::v2_witness::{self, RawBallot};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Replicated,
    Witness,
    FiatShamir,
}

pub struct BoardConfig {
    pub profile: Profile,
    pub nonce: Seed,
    pub voters: Vec<u64>,
    pub mixers: Vec<u64>,
    pub quorum: Vec<usize>,
}
impl BoardConfig {
    pub fn basis(&self, p: &Params, d: &DkgPublic) -> Result<Digest, String> {
        let distinct = |s: &[u64]| s.iter().collect::<HashSet<_>>().len() == s.len();
        if p.cfg.trustees != 3
            || p.cfg.threshold != 2
            || p.cfg.t != 257
            || self.voters.is_empty()
            || self.voters.len() > p.cfg.n_max
            || self.mixers.len() != p.cfg.mixers
            || self.mixers.is_empty()
            || !distinct(&self.voters)
            || !distinct(&self.mixers)
            || !dkg::quorum_ok(p, &self.quorum)
            || !dkg::verify_public(p, d)
        {
            return Err("invalid research setup or role roster".into());
        }
        let c = &p.cfg;
        let mut h = Hasher::new("pqmix/v2/synthetic-election-setup");
        h.bytes(&self.nonce).u64(match self.profile {
            Profile::Replicated => 3,
            Profile::Witness => 1,
            Profile::FiatShamir => 2,
        });
        for x in [
            c.n,
            c.ell,
            c.t as usize,
            c.be as usize,
            c.n_max,
            c.trustees,
            c.threshold,
            c.mixers,
            c.lambda_stat as usize,
            c.nu,
            c.k,
            c.r,
            c.td,
            c.rd,
        ] {
            h.u64(x as u64);
        }
        h.u64s(&p.ring.ms.iter().map(|m| m.p).collect::<Vec<_>>());
        h.u64s(&self.voters).u64s(&self.mixers);
        h.u64s(&self.quorum.iter().map(|&i| i as u64).collect::<Vec<_>>());
        h.bytes(&d.a_seed)
            .poly(&d.pk.a.v)
            .poly(&d.pk.b.v)
            .bytes(&d.pk.digest);
        h.u64(d.subsets.len() as u64);
        for set in &d.subsets {
            h.u64s(&set.iter().map(|&i| i as u64).collect::<Vec<_>>());
        }
        h.u64(d.contributions.len() as u64);
        for group in &d.contributions {
            h.u64(group.len() as u64);
            for e in group {
                h.u64(e.dealer as u64)
                    .bytes(&e.commit)
                    .bytes(&e.salt)
                    .poly(&e.b);
            }
        }
        h.u64(d.b_sub.len() as u64);
        for b in &d.b_sub {
            h.poly(b);
        }
        Ok(h.finish())
    }
    pub fn context(
        &self,
        p: &Params,
        d: &DkgPublic,
        roster: &PublicRoster,
    ) -> Result<Digest, String> {
        let mut h = Hasher::new("pqmix/v2/authenticated-setup");
        h.bytes(&self.basis(p, d)?).bytes(&roster.anchor());
        Ok(h.finish())
    }
}
pub fn fs_ballot_context(ctx: &Digest, slot: usize, owner: u64) -> Digest {
    let mut h = Hasher::new("pqmix/v2/fs-credential");
    h.bytes(ctx).u64(slot as u64).u64(owner);
    h.finish()
}
pub fn fs_frozen(ctx: &Digest, ballots: &[Ballot]) -> Digest {
    let mut h = Hasher::new("pqmix/v2/fs-frozen-board");
    h.bytes(ctx).u64(ballots.len() as u64);
    for b in ballots {
        h.bytes(&ballot::tracker(b));
    }
    h.finish()
}
pub fn fs_mix_context(frozen: &Digest, stage: usize, mixer: u64) -> Digest {
    let mut h = Hasher::new("pqmix/v2/fs-mix-authority");
    h.bytes(frozen).u64(stage as u64).u64(mixer);
    h.finish()
}
pub enum AcceptedCheck {
    Witness(Signature),
    Replicated(Box<CheckCertificate>),
}
impl AcceptedCheck {
    fn verify(
        &self,
        profile: Profile,
        p: &Params,
        roster: &PublicRoster,
        kind: Request,
        index: usize,
        owner: u64,
        ordinal: usize,
        stmt: &Digest,
    ) -> Result<Digest, String> {
        match (profile, self) {
            (Profile::Witness, Self::Witness(s)) if roster.receipt(ordinal, stmt, s) => Ok(*stmt),
            (Profile::Replicated, Self::Replicated(c)) => {
                c.verify(p, roster, kind, index, owner, ordinal, stmt)
            }
            _ => Err("invalid authority or witness-check receipt".into()),
        }
    }
}
pub enum PublicChain {
    Registered {
        ballots: Vec<(RawBallot, AcceptedCheck)>,
        stages: Vec<(Vec<Ct>, AcceptedCheck)>,
    },
    FiatShamir {
        ballots: Vec<Ballot>,
        stages: Vec<(Vec<Ct>, ShuffleProof)>,
    },
}
/// Anchors are obtained before mixing over the assumed authenticated board channel.
pub fn verify_chain(
    p: &Params,
    d: &DkgPublic,
    cfg: &BoardConfig,
    roster: &PublicRoster,
    fixed: &Digest,
    chain: &PublicChain,
) -> Result<Vec<Ct>, String> {
    let ctx = cfg.context(p, d, roster)?;
    let nv = cfg.voters.len();
    let mut seen = HashSet::new();
    let mut used_mask_ids = HashSet::new();
    let mut consume = |proof: &AcceptedCheck| -> Result<(), String> {
        if let AcceptedCheck::Replicated(record) = proof {
            if !used_mask_ids.insert(record.masked.batch_id) {
                return Err("input mask batch identifier repeated".into());
            }
        }
        Ok(())
    };
    let mut add_unique = |u: &crate::ring::RPoly, v: &crate::ring::RPoly| {
        let mut h = Hasher::new("pqmix/v2/cast-ciphertext");
        h.poly(u).poly(v);
        seen.insert(h.finish())
    };
    match (cfg.profile, chain) {
        (Profile::Witness | Profile::Replicated, PublicChain::Registered { ballots, stages }) => {
            if ballots.len() != nv || stages.len() != cfg.mixers.len() {
                return Err("wrong witness board shape".into());
            }
            let setup = v2_witness::setup_statement(p, &d.pk, &ctx, &cfg.voters, &cfg.mixers);
            let mut receipts = Vec::with_capacity(nv);
            let mut current = Vec::with_capacity(nv);
            for (i, (b, sig)) in ballots.iter().enumerate() {
                consume(sig)?;
                let c = b.project(p)?;
                let msg = v2_witness::ballot_statement(&setup, i, cfg.voters[i], b);
                if !add_unique(&b.u, &b.v) {
                    return Err("invalid cast receipt".into());
                }
                receipts.push(sig.verify(
                    cfg.profile,
                    p,
                    roster,
                    Request::Cast,
                    i,
                    cfg.voters[i],
                    i,
                    &msg,
                )?);
                current.push(c);
            }
            let frozen = v2_witness::board_statement(&setup, &receipts);
            if &frozen != fixed {
                return Err("cast list differs from authenticated board".into());
            }
            let mut previous = frozen;
            for (stage, (out, sig)) in stages.iter().enumerate() {
                if out.len() != nv || out.iter().any(|c| !c.shape_ok(p)) {
                    return Err("invalid mix shape".into());
                }
                consume(sig)?;
                let msg = v2_witness::mix_statement(
                    &frozen,
                    &previous,
                    stage,
                    cfg.mixers[stage],
                    &current,
                    out,
                );
                previous = sig.verify(
                    cfg.profile,
                    p,
                    roster,
                    Request::Mix(nv),
                    stage,
                    cfg.mixers[stage],
                    nv + stage,
                    &msg,
                )?;
                current = out.clone();
            }
            Ok(current)
        }
        (Profile::FiatShamir, PublicChain::FiatShamir { ballots, stages }) => {
            if ballots.len() != nv
                || stages.len() != cfg.mixers.len()
                || &fs_frozen(&ctx, ballots) != fixed
            {
                return Err("Fiat–Shamir board differs from anchor or expected shape".into());
            }
            let mut current = Vec::with_capacity(nv);
            for (slot, b) in ballots.iter().enumerate() {
                if !ballot::verify(
                    p,
                    &d.pk,
                    &fs_ballot_context(&ctx, slot, cfg.voters[slot]),
                    b,
                ) || !add_unique(&b.u, &b.v)
                {
                    return Err("invalid cast proof or repeated ciphertext".into());
                }
                current.push(ballot::strip(p, b));
            }
            for (i, (out, proof)) in stages.iter().enumerate() {
                if !shuffle::verify(
                    p,
                    &d.pk,
                    &fs_mix_context(fixed, i, cfg.mixers[i]),
                    &current,
                    out,
                    proof,
                ) {
                    return Err("invalid shuffle proof".into());
                }
                current = out.clone();
            }
            Ok(current)
        }
        _ => Err("proof profile differs from authenticated setup".into()),
    }
}
pub fn verify_tally(
    p: &Params,
    d: &DkgPublic,
    cfg: &BoardConfig,
    roster: &PublicRoster,
    fixed: &Digest,
    chain: &PublicChain,
    opening: &Opening,
    cert: &OpeningCertificate,
) -> Result<Vec<Vec<u64>>, String> {
    let final_rows = verify_chain(p, d, cfg, roster, fixed, chain)?;
    roster.verify_opening(opening, cert)?;
    v2_open::check_public(p, fixed, d, &cfg.quorum, &final_rows, opening)
}
