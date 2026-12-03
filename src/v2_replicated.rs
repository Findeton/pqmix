//! Private witness checking from offline mask bits, replicated local shares, and an authenticated bulletin.
use crate::hash::{Digest, Hasher};
use crate::params::Params;
use crate::pke::{Ct, PublicKey};
use crate::sample::Seed;
use crate::v2_auth::{PublicRoster, Signers};
use crate::v2_linear::{self, HolderResiduals};
use crate::v2_private_check::{self, MaskedInput, OfflineInput};
use crate::v2_sign::Signature;
use crate::v2_witness::RawBallot;

#[derive(Clone, Copy)]
pub enum Request {
    Cast,
    Mix(usize),
}

/// Proof data available to an external verifier. The bulletin is the single common
/// view for every validator. Incoming posts come from the authenticated role channel.
pub struct CheckCertificate {
    pub masked: MaskedInput,
    pub posts: [HolderResiduals; 3],
    pub endorsements: [Signature; 3],
}

fn references<T>(pieces: &[[T; 2]; 3], holder: usize) -> [&T; 2] {
    let mut known = (0..3).filter(|&piece| piece != holder).map(|piece| {
        let holder_position = holder - usize::from(piece < holder);
        &pieces[piece][holder_position]
    });
    [
        known.next().expect("first held piece"),
        known.next().expect("second held piece"),
    ]
}
fn public_digest(
    p: &Params,
    request: Request,
    index: usize,
    owner: u64,
    statement: &Digest,
    masked: &MaskedInput,
    posts: &[HolderResiduals; 3],
) -> Result<Digest, String> {
    let mask = match request {
        Request::Cast if posts.iter().all(HolderResiduals::is_cast) => {
            masked.validate_ballot(p, statement, index, owner)?
        }
        Request::Mix(n) if posts.iter().all(|h| h.is_mix(n)) => {
            masked.validate_mix(p, statement, index, owner, n)?
        }
        _ => return Err("wrong residual layout for request".into()),
    };
    v2_linear::accept(p, statement, &mask, posts)
}
fn holder_post_digest(stmt: &Digest, masked: &Digest, post: &HolderResiduals) -> Digest {
    let mut h = Hasher::new("pqmix/v2/holder-local-residual-post");
    h.bytes(stmt).bytes(masked).u64(post.holder() as u64);
    for portion in post.portions() {
        h.u64(portion.len() as u64);
        for block in portion {
            h.poly(block);
        }
    }
    h.finish()
}
impl CheckCertificate {
    fn issue(
        p: &Params,
        sign: &mut Signers,
        request: Request,
        index: usize,
        owner: u64,
        ordinal: usize,
        statement: &Digest,
        masked: MaskedInput,
        posts: [HolderResiduals; 3],
        retained: [Digest; 3],
    ) -> Result<(Self, Digest), String> {
        // On a nonforking authenticated board all three validators apply the same
        // deterministic test to the six holder-local posts before releasing a signature.
        let digest = public_digest(p, request, index, owner, statement, &masked, &posts)?;
        let first = ordinal.checked_mul(3).ok_or("role key index overflow")?;
        let want_mask = match request {
            Request::Cast => masked.validate_ballot(p, statement, index, owner)?,
            Request::Mix(n) => masked.validate_mix(p, statement, index, owner, n)?,
        };
        let mut approve = |party: usize| -> Result<Signature, String> {
            if retained[party] != holder_post_digest(statement, &want_mask, &posts[party]) {
                return Err("validator's own residual post differs from its retained value".into());
            }
            sign.receipt(first + party, &digest)
        };
        let endorsements = [approve(0)?, approve(1)?, approve(2)?];
        Ok((
            Self {
                masked,
                posts,
                endorsements,
            },
            digest,
        ))
    }
    pub fn verify(
        &self,
        p: &Params,
        public: &PublicRoster,
        request: Request,
        index: usize,
        owner: u64,
        ordinal: usize,
        statement: &Digest,
    ) -> Result<Digest, String> {
        let digest = public_digest(
            p,
            request,
            index,
            owner,
            statement,
            &self.masked,
            &self.posts,
        )?;
        let first = ordinal.checked_mul(3).ok_or("role key index overflow")?;
        if self
            .endorsements
            .iter()
            .enumerate()
            .any(|(h, s)| !public.receipt(first + h, &digest, s))
        {
            return Err("private relation lacks co-verifier endorsements".into());
        }
        Ok(digest)
    }
    /// Harness-only conditional coupling. The standalone public verifier never calls this.
    pub fn matches_each_corrupt_residual_view(&self, p: &Params) -> Result<bool, String> {
        for h in &self.posts {
            if v2_linear::simulate_accepted(p, h)? != self.posts {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
pub fn certify_cast(
    p: &Params,
    pk: &PublicKey,
    sign: &mut Signers,
    statement: &Digest,
    slot: usize,
    id: u64,
    raw: &RawBallot,
    msg: &[u64],
    seed: &Seed,
    ticket: OfflineInput,
) -> Result<(CheckCertificate, Digest), String> {
    // Only the originating applicant uses its clear vote, encryption seed and input pads.
    let input = ticket
        .bind(p, statement)?
        .submit_ballot(p, statement, slot, id, msg, seed)?;
    let digest = input.public.validate_ballot(p, statement, slot, id)?;
    let local = |h| {
        v2_linear::ballot_holder(
            p,
            pk,
            raw,
            statement,
            &digest,
            h,
            references(&input.holders, h),
        )
    };
    let posts = [local(0)?, local(1)?, local(2)?];
    let retained = posts
        .each_ref()
        .map(|post| holder_post_digest(statement, &digest, post));
    CheckCertificate::issue(
        p,
        sign,
        Request::Cast,
        slot,
        id,
        slot,
        statement,
        input.public,
        posts,
        retained,
    )
}
pub fn certify_mix(
    p: &Params,
    pk: &PublicKey,
    sign: &mut Signers,
    statement: &Digest,
    stage: usize,
    id: u64,
    ordinal: usize,
    previous: &[Ct],
    next: &[Ct],
    seed: &Seed,
    ticket: OfflineInput,
) -> Result<(CheckCertificate, Digest), String> {
    let n = previous.len();
    let input = ticket
        .bind(p, statement)?
        .submit_mix(p, statement, stage, id, n, seed)?;
    let digest = input.public.validate_mix(p, statement, stage, id, n)?;
    let local = |h| {
        v2_linear::mix_holder(
            p,
            pk,
            previous,
            next,
            statement,
            &digest,
            h,
            references(&input.holders, h),
        )
    };
    let posts = [local(0)?, local(1)?, local(2)?];
    let retained = posts
        .each_ref()
        .map(|post| holder_post_digest(statement, &digest, post));
    CheckCertificate::issue(
        p,
        sign,
        Request::Mix(n),
        stage,
        id,
        ordinal,
        statement,
        input.public,
        posts,
        retained,
    )
}

pub fn simulate_cast_check(
    p: &Params,
    pk: &PublicKey,
    s: &Digest,
    slot: usize,
    id: u64,
    raw: &RawBallot,
    c: usize,
) -> Result<(), String> {
    let (masked, _local_tapes, pieces) =
        v2_private_check::simulate_ballot_prefix(p, s, slot, id, c)?;
    let h = masked.validate_ballot(p, s, slot, id)?;
    let local = v2_linear::ballot_holder(p, pk, raw, s, &h, c, [&pieces[0], &pieces[1]])?;
    let posts = v2_linear::simulate_accepted(p, &local)?;
    public_digest(p, Request::Cast, slot, id, s, &masked, &posts).map(|_| ())
}
pub fn simulate_mix_check(
    p: &Params,
    pk: &PublicKey,
    s: &Digest,
    stage: usize,
    id: u64,
    before: &[Ct],
    after: &[Ct],
    c: usize,
) -> Result<(), String> {
    let n = before.len();
    let (masked, _local_tapes, pieces) =
        v2_private_check::simulate_mix_prefix(p, s, stage, id, n, c)?;
    let h = masked.validate_mix(p, s, stage, id, n)?;
    let local = v2_linear::mix_holder(p, pk, before, after, s, &h, c, [&pieces[0], &pieces[1]])?;
    let posts = v2_linear::simulate_accepted(p, &local)?;
    public_digest(p, Request::Mix(n), stage, id, s, &masked, &posts).map(|_| ())
}
