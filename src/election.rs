use crate::archive::{Cast, Header, MIXERS, Switch, add_record, board_pin};
use crate::group::{
    Blinding, Cipher, Coins, Digest, ElectionBase, Image, bytes, context, g1, invalid,
};
use crate::proof::Statement;
use crate::routing::{permutation, route, strides, switches};
use crate::threshold::{self, Menu, Trustee};
use bls12_381::{G1Affine, G2Projective as G2};
use std::io::{self, Read, Write};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tally {
    pub counts: Vec<usize>,
}
impl Tally {
    fn new(choices: u8) -> Self {
        Self {
            counts: vec![0; usize::from(choices)],
        }
    }
    fn record(&mut self, v: u8) {
        if v > 0 {
            self.counts[usize::from(v) - 1] += 1;
        }
    }
    fn finish(self, n: usize) -> io::Result<Self> {
        if self.counts.iter().sum::<usize>() != n {
            return Err(invalid("wrong number of padding ballots"));
        }
        Ok(self)
    }
}
pub type BoardPin = [u8; 64];

fn select_labels(labels: &[Cipher], header: Header, slot: usize) -> &[Cipher] {
    let range = header.allowed(slot);
    &labels[usize::from(*range.start())..=usize::from(*range.end())]
}

fn cast(
    header: Header,
    key: &ElectionBase,
    id: &Digest,
    slot: usize,
    labels: &[Cipher],
    vote: u8,
    rng: &mut impl Read,
) -> io::Result<(Cipher, Cast)> {
    let allowed = select_labels(labels, header, slot);
    let branch = if slot < header.n {
        usize::from(vote - 1)
    } else {
        0
    };
    let coins = Blinding::draw(rng)?;
    let mut selected = labels[0];
    for (i, label) in labels.iter().enumerate() {
        selected.conditional_assign(label, (i as u8).ct_eq(&vote));
    }
    let c = Cipher::map(key, coins).plus(selected);
    let pos = context(b"cast", id, &[slot]);
    let public_labels = allowed.iter().map(|l| l.d).collect::<Vec<_>>();
    let public = Statement::cast(pos.clone(), key, c.d, &public_labels);
    let proof = public.prove(branch, &[coins.r], rng)?;
    public.verify(&proof)?;
    let private = Statement::cast(pos, key, c, allowed);
    private.verify(&private.prove(branch, &[coins], rng)?)?;
    Ok((c, Cast { d: c.d, proof }))
}

struct VerifiedCasts {
    rows: Vec<Cipher>,
    pin: Digest,
}
fn freeze_casts(
    header: Header,
    key: &ElectionBase,
    votes: &[u8],
    out: &mut impl Write,
    rng: &mut impl Read,
) -> io::Result<VerifiedCasts> {
    let id = header.id();
    let labels = (0..=header.choices).map(Cipher::label).collect::<Vec<_>>();
    let mut rows = Vec::with_capacity(header.padded());
    let mut casts = Vec::with_capacity(header.padded());
    out.write_all(&header.encode())?;
    for slot in 0..header.padded() {
        let vote = votes.get(slot).copied().unwrap_or(0);
        let (c, entry) = cast(header, key, &id, slot, &labels, vote, rng)?;
        out.write_all(&entry.encode())?;
        casts.push(entry);
        rows.push(c);
    }
    let pin = board_pin(header, &casts);
    Ok(VerifiedCasts { rows, pin })
}

struct ClearedMix {
    rows: Vec<Cipher>,
    chain: Digest,
}
fn mix(
    key: &ElectionBase,
    casts: VerifiedCasts,
    writer: &mut impl Write,
    rng: &mut impl Read,
) -> io::Result<ClearedMix> {
    let VerifiedCasts {
        mut rows,
        pin: mut chain,
    } = casts;
    let n = rows.len();
    for stage in 0..MIXERS {
        let settings = route(&permutation(n, rng)?);
        for (layer, (stride, swaps)) in strides(n).into_iter().zip(settings).enumerate() {
            let mut next = context(b"public layer", &chain, &[stage, layer]);
            for (i, ([a, b], cross)) in switches(n, stride).zip(swaps).enumerate() {
                let pos = context(b"switch", &chain, &[stage, layer, i]);
                let input = [rows[a], rows[b]];
                let w = [Blinding::draw(rng)?, Blinding::draw(rng)?];
                let bit = usize::from(cross);
                let [mut left, mut right] = input;
                Cipher::conditional_swap(&mut left, &mut right, Choice::from(u8::from(cross)));
                let out = [
                    left.plus(Cipher::map(key, w[0])),
                    right.plus(Cipher::map(key, w[1])),
                ];
                let public =
                    Statement::switch(pos.clone(), key, input.map(|x| x.d), out.map(|x| x.d));
                let proof = public.prove(bit, &w.map(|x| x.r), rng)?;
                public.verify(&proof)?;
                let private = Statement::switch(pos, key, input, out);
                private.verify(&private.prove(bit, &w, rng)?)?;
                let record = Switch {
                    out: out.map(|x| x.d),
                    proof,
                };
                add_record(writer, &mut next, &record.encode())?;
                [rows[a], rows[b]] = out;
            }
            chain = next.digest();
        }
    }
    Ok(ClearedMix { rows, chain })
}

// Only this module can mint the authorization for a terminal row.
pub(crate) struct VerifiedRow<'a> {
    chain: &'a Digest,
    index: usize,
    key: threshold::PublicKey,
    ciphertext: Cipher,
}
impl<'a> VerifiedRow<'a> {
    pub(crate) fn parts(self) -> (&'a Digest, usize, threshold::PublicKey, Cipher) {
        (self.chain, self.index, self.key, self.ciphertext)
    }
}
impl ClearedMix {
    fn open(
        self,
        header: Header,
        trustees: [&Trustee; 2],
        out: &mut impl Write,
        rng: &mut impl Read,
    ) -> io::Result<Tally> {
        let menu = Menu::new(header.choices);
        let mut tally = Tally::new(header.choices);
        for (i, c) in self.rows.into_iter().enumerate() {
            let row = VerifiedRow {
                chain: &self.chain,
                index: i,
                key: header.key,
                ciphertext: c,
            };
            let opening = threshold::open_verified_row(row, trustees, rng)?;
            let v = menu.decode(c.d, opening)?;
            out.write_all(&[v])?;
            out.write_all(&G1Affine::from(opening).to_compressed())?;
            tally.record(v);
        }
        tally.finish(header.n)
    }
}

pub(crate) fn produce(
    votes: &[u8],
    choices: u8,
    out: &mut impl Write,
    rng: &mut impl Read,
) -> io::Result<(BoardPin, Tally)> {
    Header::check_size(votes.len(), choices)?;
    if !votes.iter().all(|v| (1..=choices).contains(v)) {
        return Err(invalid("invalid voter choice"));
    }
    let session = bytes(rng)?;
    let (key, trustees) = threshold::deal(rng)?;
    let header = Header {
        n: votes.len(),
        choices,
        session,
        key,
    };
    let base = ElectionBase::new(key.y);
    let casts = freeze_casts(header, &base, votes, out, rng)?;
    let pin = casts.pin;
    let cleared = mix(&base, casts, out, rng)?;
    let tally = cleared.open(header, [&trustees[0], &trustees[2]], out, rng)?;
    out.flush()?;
    Ok((pin, tally))
}

/// Check an archive against the independently retained cast-board pin with O(n) working memory.
pub fn verify(mut archive: impl Read, expected: &BoardPin) -> io::Result<Tally> {
    let h = Header::read(&mut archive)?;
    let n = h.padded();
    let id = h.id();
    let base = ElectionBase::new(h.key.y);
    let key = &base;
    let casts = (0..n)
        .map(|slot| Cast::read(&mut archive, h.allowed(slot).count()))
        .collect::<io::Result<Vec<_>>>()?;
    let mut chain = board_pin(h, &casts);
    if &chain != expected {
        return Err(invalid("frozen board pin mismatch"));
    }
    let labels = (0..=h.choices)
        .map(|v| Cipher::label(v).d)
        .collect::<Vec<_>>();
    let mut rows = Vec::<G2>::with_capacity(n);
    for (slot, c) in casts.into_iter().enumerate() {
        let range = h.allowed(slot);
        let choices = &labels[usize::from(*range.start())..=usize::from(*range.end())];
        let s = Statement::cast(context(b"cast", &id, &[slot]), key, c.d, choices);
        s.verify(&c.proof)?;
        rows.push(c.d);
    }
    for stage in 0..MIXERS {
        for (layer, stride) in strides(n).into_iter().enumerate() {
            let mut next = context(b"public layer", &chain, &[stage, layer]);
            for (i, [a, b]) in switches(n, stride).enumerate() {
                let sw = Switch::read(&mut archive)?;
                let s = Statement::switch(
                    context(b"switch", &chain, &[stage, layer, i]),
                    key,
                    [rows[a], rows[b]],
                    sw.out,
                );
                s.verify(&sw.proof)?;
                next.add(&sw.encode());
                [rows[a], rows[b]] = sw.out;
            }
            chain = next.digest();
        }
    }
    let menu = Menu::new(h.choices);
    let mut tally = Tally::new(h.choices);
    for row in rows {
        let [v] = bytes(&mut archive)?;
        let opening = g1(&mut archive)?;
        menu.check(row, opening, v)?;
        tally.record(v);
    }
    loop {
        match archive.read(&mut [0]) {
            Ok(0) => break,
            Ok(_) => return Err(invalid("trailing archive data")),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    tally.finish(h.n)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrong_real_or_padding_count_cannot_finish() {
        let mut tally = Tally::new(2);
        tally.record(0);
        tally.record(1);
        assert!(tally.finish(2).is_err());
    }
}
