use crate::group::{Cipher, Digest, context, invalid, random_scalar};
use crate::group::{mul_g, vote_base};
use bls12_381::{G1Affine, G1Projective as G1, G2Affine, G2Projective as G2, Gt, Scalar, pairing};
use std::io::{self, Read};

#[derive(Clone, Copy)]
pub(crate) struct PublicKey {
    pub y: G1,
    pub slope: G1,
}
impl PublicKey {
    pub(crate) fn validate(self) -> io::Result<()> {
        if [self.y, self.slope, self.at(1), self.at(2), self.at(3)].contains(&G1::identity()) {
            return Err(invalid("degenerate trustee key"));
        }
        Ok(())
    }
    fn at(self, i: u8) -> G1 {
        self.y + self.slope * Scalar::from(u64::from(i))
    }
}

pub(crate) struct Trustee {
    index: u8,
    secret: Scalar,
}
pub(crate) fn deal(rng: &mut impl Read) -> io::Result<(PublicKey, [Trustee; 3])> {
    for _ in 0..crate::group::MAX_REJECTION_ATTEMPTS {
        let x = random_scalar(rng)?;
        let slope = random_scalar(rng)?;
        let key = PublicKey {
            y: mul_g(x),
            slope: mul_g(slope),
        };
        if key.validate().is_err() {
            continue;
        }
        let trustees = [1, 2, 3].map(|index| Trustee {
            index,
            secret: x + slope * Scalar::from(u64::from(index)),
        });
        return Ok((key, trustees));
    }
    Err(invalid(
        "entropy source repeatedly produced a degenerate dealer key",
    ))
}

struct Share {
    index: u8,
    value: G1,
    e: Scalar,
    z: Scalar,
}
fn share_challenge(
    pin: &Digest,
    row: usize,
    key: PublicKey,
    index: u8,
    c: Cipher,
    value: G1,
    announcements: [G1; 2],
) -> Scalar {
    let [t0, t1] = announcements;
    let mut t = context(b"private trustee share", pin, &[row, index.into()]);
    for p in [key.y, key.slope, key.at(index), c.a, c.b, value, t0, t1] {
        t.add(&G1Affine::from(p).to_compressed());
    }
    t.add(&G2Affine::from(c.d).to_compressed());
    t.challenge()
}
impl Trustee {
    fn share(
        &self,
        pin: &Digest,
        row: usize,
        key: PublicKey,
        c: Cipher,
        rng: &mut impl Read,
    ) -> io::Result<Share> {
        let value = c.a * self.secret;
        let mask = random_scalar(rng)?;
        let e = share_challenge(
            pin,
            row,
            key,
            self.index,
            c,
            value,
            [mul_g(mask), c.a * mask],
        );
        Ok(Share {
            index: self.index,
            value,
            e,
            z: mask + e * self.secret,
        })
    }
}
impl Share {
    fn check(&self, pin: &Digest, row: usize, key: PublicKey, c: Cipher) -> io::Result<()> {
        if !(1..=3).contains(&self.index) {
            return Err(invalid("unknown trustee"));
        }
        let t0 = mul_g(self.z) - key.at(self.index) * self.e;
        let t1 = c.a * self.z - self.value * self.e;
        if self.e != share_challenge(pin, row, key, self.index, c, self.value, [t0, t1]) {
            return Err(invalid("trustee share proof"));
        }
        Ok(())
    }
}
fn recover(
    pin: &Digest,
    row: usize,
    key: PublicKey,
    c: Cipher,
    shares: [Share; 2],
) -> io::Result<G1> {
    let [a, b] = shares;
    if a.index == b.index {
        return Err(invalid("duplicate trustee"));
    }
    a.check(pin, row, key, c)?;
    b.check(pin, row, key, c)?;
    let i = Scalar::from(u64::from(a.index));
    let j = Scalar::from(u64::from(b.index));
    let inv = Option::<Scalar>::from((j - i).invert()).ok_or_else(|| invalid("singular quorum"))?;
    Ok(c.b - (a.value * (j * inv) - b.value * (i * inv)))
}

pub(crate) fn open_verified_row(
    row: crate::election::VerifiedRow<'_>,
    trustees: [&Trustee; 2],
    rng: &mut impl Read,
) -> io::Result<G1> {
    let (pin, i, key, c) = row.parts();
    let [a, b] = trustees;
    recover(
        pin,
        i,
        key,
        c,
        [a.share(pin, i, key, c, rng)?, b.share(pin, i, key, c, rng)?],
    )
}

pub(crate) struct Menu {
    entries: Vec<Gt>,
}
impl Menu {
    pub(crate) fn new(choices: u8) -> Self {
        let unit = pairing(&G1Affine::generator(), &G2Affine::from(vote_base()));
        let mut entries = vec![Gt::identity()];
        for _ in 0..choices {
            entries.push(*entries.last().unwrap() + unit);
        }
        Self { entries }
    }
    fn target(d: G2, opening: G1) -> Gt {
        // Combine both pairings before the single final exponentiation.
        use bls12_381::{G2Prepared, multi_miller_loop};
        use std::sync::OnceLock;
        static H: OnceLock<G2Prepared> = OnceLock::new();
        let h = H.get_or_init(|| G2Prepared::from(G2Affine::generator()));
        let d = G2Prepared::from(G2Affine::from(d));
        multi_miller_loop(&[(&G1Affine::generator(), &d), (&G1Affine::from(-opening), h)])
            .final_exponentiation()
    }
    pub(crate) fn decode(&self, d: G2, opening: G1) -> io::Result<u8> {
        let target = Self::target(d, opening);
        self.entries
            .iter()
            .position(|v| *v == target)
            .map(|v| v as u8)
            .ok_or_else(|| invalid("opening outside menu"))
    }
    pub(crate) fn check(&self, d: G2, opening: G1, label: u8) -> io::Result<()> {
        if self.entries.get(usize::from(label)) != Some(&Self::target(d, opening)) {
            return Err(invalid("invalid final opening"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::{Blinding, Coins, Image};
    use crate::tests::TestTape;
    #[test]
    fn every_quorum_reconstructs_and_wrong_shares_fail() {
        let mut rng = TestTape::new(17);
        let (key, ts) = deal(&mut rng).unwrap();
        let pin = [8; 64];
        let w = Blinding::draw(&mut rng).unwrap();
        let c = Cipher::map(&crate::group::ElectionBase::new(key.y), w).plus(Cipher::label(2));
        let expected = mul_g(w.r);
        for [a, b] in [[0, 1], [0, 2], [1, 2], [2, 0]] {
            let shares = [
                ts[a].share(&pin, 0, key, c, &mut rng).unwrap(),
                ts[b].share(&pin, 0, key, c, &mut rng).unwrap(),
            ];
            assert_eq!(recover(&pin, 0, key, c, shares).unwrap(), expected);
        }
        let sig = |i: usize, rng: &mut TestTape| ts[i].share(&pin, 0, key, c, rng).unwrap();
        assert!(recover(&pin, 0, key, c, [sig(0, &mut rng), sig(0, &mut rng)]).is_err());
        let mut wrong = sig(1, &mut rng);
        wrong.value += G1::generator();
        assert!(recover(&pin, 0, key, c, [sig(0, &mut rng), wrong]).is_err());
        assert!(recover(&pin, 1, key, c, [sig(0, &mut rng), sig(1, &mut rng)]).is_err());
        let mut unknown = sig(1, &mut rng);
        unknown.index = 4;
        assert!(recover(&pin, 0, key, c, [sig(0, &mut rng), unknown]).is_err());
        let menu = Menu::new(3);
        assert_eq!(menu.decode(c.d, expected).unwrap(), 2);
        assert!(menu.check(c.d, expected, 1).is_err());
        assert!(menu.check(c.d, expected, 4).is_err());
    }
    #[test]
    fn rejects_identity_dealer_commitments_and_zero_share() {
        let g = G1::generator();
        for key in [
            PublicKey {
                y: g,
                slope: G1::identity(),
            },
            PublicKey {
                y: G1::identity(),
                slope: g,
            },
            PublicKey { y: g, slope: -g },
        ] {
            assert!(key.validate().is_err());
        }
    }
}
