//! One authenticated batch per holder, piece and phase, plus optional witness-service receipts.
use crate::hash::{Digest, Hasher};
use crate::v2_open::{Opening, Stage};
use crate::v2_sign::{keygen, Signature, SigningKey, VerificationKey};

pub struct PublicRoster {
    keys: Vec<VerificationKey>,
    anchor: Digest,
}
pub struct Signers {
    keys: Vec<Option<SigningKey>>,
}
pub struct StageCertificate {
    signatures: Vec<Signature>,
}
pub struct OpeningCertificate {
    phase: StageCertificate,
    round: StageCertificate,
}

fn phase_start(stage: Stage) -> usize {
    match stage {
        Stage::Phase => 0,
        Stage::Round => 6,
    }
}
pub fn setup(base: &Digest, receipt_slots: usize) -> (PublicRoster, Signers) {
    let mut public = Vec::new();
    let mut private = Vec::new();
    let mut roster = Hasher::new("pqmix/v2/public-role-key-roster");
    roster.bytes(base).u64(receipt_slots as u64);
    let mut add = |h: Hasher| {
        let (s, v) = keygen(&h.finish());
        roster.bytes(&v.fingerprint());
        public.push(v);
        private.push(Some(s));
    };
    for phase in [0, 1] {
        for piece in 0..3 {
            for holder in (0..3).filter(|i| *i != piece) {
                let mut h = Hasher::new("pqmix/v2/holder-batch-key");
                h.bytes(base).u64(phase).u64(piece).u64(holder);
                add(h);
            }
        }
    }
    for slot in 0..receipt_slots {
        let mut h = Hasher::new("pqmix/v2/registered-cast-or-mix-receipt-key");
        h.bytes(base).u64(slot as u64);
        add(h);
    }
    (
        PublicRoster {
            keys: public,
            anchor: roster.finish(),
        },
        Signers { keys: private },
    )
}
impl PublicRoster {
    pub fn anchor(&self) -> Digest {
        self.anchor
    }
    pub fn receipt(&self, slot: usize, statement: &Digest, signature: &Signature) -> bool {
        slot.checked_add(12)
            .and_then(|i| self.keys.get(i))
            .is_some_and(|k| k.verify(statement, signature))
    }
    fn verify_stage(&self, stage: Stage, pieces: &[Digest; 3], cert: &StageCertificate) -> bool {
        cert.signatures.len() == 6
            && cert
                .signatures
                .iter()
                .enumerate()
                .all(|(i, s)| self.keys[phase_start(stage) + i].verify(&pieces[i / 2], s))
    }
    pub fn verify_opening(
        &self,
        opening: &Opening,
        cert: &OpeningCertificate,
    ) -> Result<(), String> {
        for (stage, c) in [(Stage::Phase, &cert.phase), (Stage::Round, &cert.round)] {
            if !self.verify_stage(stage, &opening.attestation_digests(stage), c) {
                return Err(format!("missing or invalid {stage:?} endorsement"));
            }
        }
        Ok(())
    }
}
impl Signers {
    fn sign(&mut self, slot: usize, message: &Digest) -> Result<Signature, String> {
        let key = self
            .keys
            .get_mut(slot)
            .and_then(Option::take)
            .ok_or("signing slot is unknown or already spent")?;
        Ok(key.sign(message))
    }
    pub fn receipt(&mut self, index: usize, statement: &Digest) -> Result<Signature, String> {
        self.sign(
            index.checked_add(12).ok_or("invalid receipt slot")?,
            statement,
        )
    }
    fn endorse(
        &mut self,
        public: &PublicRoster,
        stage: Stage,
        local: &[[Digest; 2]; 3],
    ) -> Result<StageCertificate, String> {
        let mut signatures = Vec::with_capacity(6);
        for (piece, holders) in local.iter().enumerate() {
            for (copy, value) in holders.iter().enumerate() {
                signatures.push(self.sign(phase_start(stage) + 2 * piece + copy, value)?);
            }
        }
        let cert = StageCertificate { signatures };
        let canonical = local.map(|pair| pair[0]);
        if !public.verify_stage(stage, &canonical, &cert) {
            return Err(format!(
                "holders failed to endorse one {stage:?} transcript"
            ));
        }
        Ok(cert)
    }
}
/// Consumes the remaining signing capability even when the online opening aborts.
pub fn certified_open<F>(
    mut signers: Signers,
    roster: &PublicRoster,
    open: F,
) -> Result<(Opening, OpeningCertificate), String>
where
    F: FnOnce(
        &mut dyn FnMut(Stage, &[[Digest; 2]; 3]) -> Result<(), String>,
    ) -> Result<Opening, String>,
{
    let mut phase = None;
    let mut round = None;
    let mut gate = |stage: Stage, values: &[[Digest; 2]; 3]| -> Result<(), String> {
        match stage {
            Stage::Phase if phase.is_none() && round.is_none() => {
                phase = Some(signers.endorse(roster, stage, values)?);
            }
            Stage::Round if phase.is_some() && round.is_none() => {
                round = Some(signers.endorse(roster, stage, values)?);
            }
            _ => return Err("opening request is repeated or out of order".into()),
        }
        Ok(())
    };
    let opening = open(&mut gate)?;
    let cert = OpeningCertificate {
        phase: phase.ok_or("missing first-phase certificate")?,
        round: round.ok_or("missing rounding certificate")?,
    };
    roster.verify_opening(&opening, &cert)?;
    Ok((opening, cert))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matching_registered_holders_and_one_use() {
        let (public, mut signing) = setup(&[29; 48], 0);
        let posts = [[[8; 48]; 2]; 3];
        let cert = signing.endorse(&public, Stage::Phase, &posts).unwrap();
        assert!(public.verify_stage(Stage::Phase, &posts.map(|x| x[0]), &cert));
        assert!(!public.verify_stage(Stage::Round, &posts.map(|x| x[0]), &cert));
        assert!(signing.endorse(&public, Stage::Phase, &posts).is_err());
    }
    #[test]
    fn mismatched_replicas_stop_before_certificate() {
        let (public, mut signing) = setup(&[67; 48], 0);
        let mut posts = [[[8; 48]; 2]; 3];
        posts[1][1] = [9; 48];
        assert!(signing.endorse(&public, Stage::Phase, &posts).is_err());
    }
}
