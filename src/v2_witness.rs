//! Ideal private relation service for the synthetic v2 witness profile.
//!
//! The submitter sends its witness over a private channel to a trusted service.
//! Sender identity and role come from the authenticated-channel caller. A real
//! network caller cannot establish either by supplying an integer. The public
//! output is an accept/reject result and, on success, a digest of public data.
//! A separate layer can sign that digest. Private inputs, their lengths beyond
//! the fixed election format, and the service's execution trace stay private.

use crate::ballot;
use crate::hash::{Digest, Hasher};
use crate::params::Params;
use crate::pke::{list_digest, Ct, PublicKey};
use crate::ring::RPoly;
use crate::sample::Seed;
use crate::shuffle;
use std::collections::HashSet;

const REJECT: &str = "private relation rejected";

/// Full cast ciphertext published by the witness profile.
#[derive(Clone, PartialEq, Eq)]
pub struct RawBallot {
    pub u: RPoly,
    pub v: RPoly,
}

impl RawBallot {
    pub fn project(&self, p: &Params) -> Result<Ct, String> {
        let full =
            |poly: &RPoly| {
                poly.0.len() == p.levels()
                    && poly.0.iter().zip(&p.ring.ms).all(|(row, prime)| {
                        row.len() == p.cfg.n && row.iter().all(|&v| v < prime.p)
                    })
            };
        if !full(&self.u) || !full(&self.v) {
            return Err(REJECT.into());
        }
        Ok(Ct {
            u: self.u.clone(),
            v: p.ring.truncate(&self.v, p.cfg.ell),
        })
    }

    fn ciphertext_digest(&self) -> Digest {
        let mut h = Hasher::new("pqmix-v2/witness/ciphertext");
        h.poly(&self.u).poly(&self.v);
        h.finish()
    }
}

/// Full honest encryption without constructing any Fiat–Shamir proof.
pub fn cast(p: &Params, pk: &PublicKey, msg: &[u64], seed: &Seed) -> Result<RawBallot, String> {
    if msg.len() != p.cfg.ell || msg.iter().any(|&m| m >= p.cfg.t) {
        return Err(REJECT.into());
    }
    let (u, v) = ballot::seeded_ciphertext(p, pk, msg, seed);
    Ok(RawBallot { u, v })
}

/// Initial public statement. The context must pin the unique election, the
/// authenticated board and the service verification-key roster.
pub fn setup_statement(
    p: &Params,
    pk: &PublicKey,
    context: &Digest,
    voter_ids: &[u64],
    mixer_ids: &[u64],
) -> Digest {
    let mut h = Hasher::new("pqmix-v2/witness/setup");
    h.bytes(context).bytes(&pk.digest);
    h.u64(p.cfg.n as u64)
        .u64(p.cfg.ell as u64)
        .u64(p.cfg.t)
        .u64(p.cfg.be as u64)
        .u64(p.cfg.n_max as u64)
        .u64(p.cfg.trustees as u64)
        .u64(p.cfg.threshold as u64)
        .u64(p.cfg.mixers as u64)
        .u64(p.levels() as u64);
    for prime in &p.ring.ms {
        h.u64(prime.p);
    }
    h.u64s(voter_ids).u64s(mixer_ids);
    h.finish()
}

pub fn ballot_statement(setup: &Digest, slot: usize, id: u64, raw: &RawBallot) -> Digest {
    let mut h = Hasher::new("pqmix-v2/witness/cast-accepted");
    h.bytes(setup)
        .u64(slot as u64)
        .u64(id)
        .poly(&raw.u)
        .poly(&raw.v);
    h.finish()
}

pub fn board_statement(setup: &Digest, ordered_ballot_receipts: &[Digest]) -> Digest {
    let mut h = Hasher::new("pqmix-v2/witness/frozen");
    h.bytes(setup).u64(ordered_ballot_receipts.len() as u64);
    for receipt in ordered_ballot_receipts {
        h.bytes(receipt);
    }
    h.finish()
}

pub fn mix_statement(
    frozen: &Digest,
    previous: &Digest,
    stage: usize,
    id: u64,
    input: &[Ct],
    output: &[Ct],
) -> Digest {
    let mut h = Hasher::new("pqmix-v2/witness/mix-accepted");
    h.bytes(frozen)
        .bytes(previous)
        .u64(stage as u64)
        .u64(id)
        .bytes(&list_digest(input))
        .bytes(&list_digest(output));
    h.finish()
}

struct PendingCast {
    receipt: Digest,
    projected: Ct,
    label: Vec<u64>,
}

/// In-process reference to the trusted service. The public API never returns a
/// submitted witness or permutation. The final equality check is available to
/// the local measurement harness after the attested public opening.
pub struct WitnessBoard<'a> {
    p: &'a Params,
    pk: &'a PublicKey,
    voter_ids: Vec<u64>,
    mixer_ids: Vec<u64>,
    setup: Digest,
    pending: Vec<Option<PendingCast>>,
    seen: HashSet<Digest>,
    frozen: Option<Digest>,
    previous: Option<Digest>,
    next_stage: usize,
    list: Vec<Ct>,
    labels: Vec<Vec<u64>>,
}

impl<'a> WitnessBoard<'a> {
    pub fn new(
        p: &'a Params,
        pk: &'a PublicKey,
        context: &Digest,
        voter_ids: &[u64],
        mixer_ids: &[u64],
    ) -> Result<Self, String> {
        let distinct = |ids: &[u64]| ids.iter().collect::<HashSet<_>>().len() == ids.len();
        if voter_ids.is_empty()
            || voter_ids.len() > p.cfg.n_max
            || voter_ids.len() > u32::MAX as usize
            || mixer_ids.is_empty()
            || mixer_ids.len() != p.cfg.mixers
            || !distinct(voter_ids)
            || !distinct(mixer_ids)
        {
            return Err(REJECT.into());
        }
        Ok(Self {
            p,
            pk,
            setup: setup_statement(p, pk, context, voter_ids, mixer_ids),
            voter_ids: voter_ids.to_vec(),
            mixer_ids: mixer_ids.to_vec(),
            pending: (0..voter_ids.len()).map(|_| None).collect(),
            seen: HashSet::new(),
            frozen: None,
            previous: None,
            next_stage: 0,
            list: Vec::new(),
            labels: Vec::new(),
        })
    }

    /// The caller authenticates the voter before passing its roster identifier.
    pub fn submit_ballot(
        &mut self,
        authenticated_id: u64,
        slot: usize,
        claimed: &RawBallot,
        msg: &[u64],
        seed: &Seed,
    ) -> Result<Digest, String> {
        if self.frozen.is_some() || self.voter_ids.get(slot) != Some(&authenticated_id) {
            return Err(REJECT.into());
        }
        if self.pending[slot].is_some() || cast(self.p, self.pk, msg, seed)? != *claimed {
            return Err(REJECT.into());
        }
        let projected = claimed.project(self.p)?;
        let receipt = ballot_statement(&self.setup, slot, authenticated_id, claimed);
        if !self.seen.insert(claimed.ciphertext_digest()) {
            return Err(REJECT.into());
        }
        self.pending[slot] = Some(PendingCast {
            receipt,
            projected,
            label: msg.to_vec(),
        });
        Ok(receipt)
    }

    /// Fix the full authenticated cast list in roster order before stage zero.
    pub fn freeze(&mut self) -> Result<Digest, String> {
        if self.frozen.is_some() || self.pending.iter().any(Option::is_none) {
            return Err(REJECT.into());
        }
        let mut receipts = Vec::with_capacity(self.pending.len());
        for cast in self.pending.drain(..).flatten() {
            receipts.push(cast.receipt);
            self.list.push(cast.projected);
            self.labels.push(cast.label);
        }
        let root = board_statement(&self.setup, &receipts);
        self.frozen = Some(root);
        self.previous = Some(root);
        Ok(root)
    }

    pub fn current(&self) -> Result<&[Ct], String> {
        self.frozen
            .as_ref()
            .map(|_| self.list.as_slice())
            .ok_or_else(|| REJECT.into())
    }

    /// Re-evaluate the whole private seeded permutation/re-encryption relation.
    /// A failed request leaves the preceding list and all receipts untouched.
    pub fn submit_mix(
        &mut self,
        authenticated_id: u64,
        stage: usize,
        claimed: &[Ct],
        seed: &Seed,
    ) -> Result<Digest, String> {
        let frozen = self.frozen.as_ref().ok_or(REJECT)?;
        let previous = self.previous.as_ref().ok_or(REJECT)?;
        if stage != self.next_stage
            || self.mixer_ids.get(stage) != Some(&authenticated_id)
            || claimed.len() != self.list.len()
            || claimed.iter().any(|ct| !ct.shape_ok(self.p))
        {
            return Err(REJECT.into());
        }
        let expected = shuffle::mix(self.p, self.pk, &self.list, seed);
        if expected != claimed {
            return Err(REJECT.into());
        }
        let receipt = mix_statement(
            frozen,
            previous,
            stage,
            authenticated_id,
            &self.list,
            claimed,
        );
        // The archived mixer indexes input rows by this output-to-input permutation.
        let perm = shuffle::perm_of(seed, self.list.len());
        self.labels = perm
            .iter()
            .map(|&i| self.labels[i as usize].clone())
            .collect();
        self.list = expected;
        self.previous = Some(receipt);
        self.next_stage += 1;
        Ok(receipt)
    }

    pub fn final_list(&self) -> Result<&[Ct], String> {
        if self.next_stage != self.mixer_ids.len() {
            return Err(REJECT.into());
        }
        self.current()
    }

    /// Private one-shot harness diagnostic following the public opening.
    /// The external service interface has no label-equality oracle.
    pub fn labels_match(self, published: &[Vec<u64>]) -> Result<bool, String> {
        self.final_list()?;
        Ok(self.labels == published)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg;
    use crate::params::Config;

    #[test]
    fn receipts_bind_full_ballots_roster_and_each_link() {
        let p = Params::new(Config::toy());
        let (dkg, _) = dkg::run(&p);
        let pk = &dkg.pk;
        let voter_ids = [7, 11];
        let mixer_ids = [27, 31];
        let context = [5; crate::hash::DIGEST_LEN];
        let setup = setup_statement(&p, pk, &context, &voter_ids, &mixer_ids);
        let mut board = WitnessBoard::new(&p, pk, &context, &voter_ids, &mixer_ids).unwrap();
        let mut messages = vec![vec![0; p.cfg.ell], vec![256; p.cfg.ell]];
        let seeds = [[8; 32], [9; 32]];
        let casts: Vec<_> = messages
            .iter()
            .zip(&seeds)
            .map(|(msg, seed)| cast(&p, pk, msg, seed).unwrap())
            .collect();
        assert!(board.freeze().is_err());
        assert!(board
            .submit_ballot(voter_ids[1], 0, &casts[0], &messages[0], &seeds[0])
            .is_err());
        let mut receipt_list = [[0; crate::hash::DIGEST_LEN]; 2];
        for slot in [1, 0] {
            let id = voter_ids[slot];
            let receipt = board
                .submit_ballot(id, slot, &casts[slot], &messages[slot], &seeds[slot])
                .unwrap();
            assert_eq!(receipt, ballot_statement(&setup, slot, id, &casts[slot]));
            receipt_list[slot] = receipt;
        }
        let frozen = board.freeze().unwrap();
        assert_eq!(frozen, board_statement(&setup, &receipt_list));
        let mut previous = frozen;
        for (stage, id) in mixer_ids.into_iter().enumerate() {
            let seed = [40 + stage as u8; 32];
            let input = board.current().unwrap();
            let output = shuffle::mix(&p, pk, input, &seed);
            let expected = mix_statement(&frozen, &previous, stage, id, input, &output);
            let perm = shuffle::perm_of(&seed, messages.len());
            messages = perm
                .iter()
                .map(|&row| messages[row as usize].clone())
                .collect();
            assert!(board.final_list().is_err());
            assert!(board
                .submit_mix(mixer_ids[1 - stage], stage, &output, &seed)
                .is_err());
            previous = board.submit_mix(id, stage, &output, &seed).unwrap();
            assert_eq!(previous, expected);
        }
        assert_eq!(board.final_list().unwrap().len(), voter_ids.len());
        assert!(board.labels_match(&messages).unwrap());
    }
}
