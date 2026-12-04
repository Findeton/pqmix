use crate::group::{Coins, Image, Transcript, invalid, random_scalar};
use bls12_381::{G1Projective as G1, Scalar};
use std::io::{self, Read};

#[derive(Clone)]
pub(crate) struct Branch<W> {
    pub e: Scalar,
    pub z: Vec<W>,
}
pub(crate) type Proof<W> = Vec<Branch<W>>;

// A branch contains one linear equation per lane. A common branch challenge
// forces both outputs of a switch to use the same straight/cross decision.
pub(crate) struct Statement<R> {
    t: Transcript,
    alternatives: Vec<Vec<R>>,
    key: G1,
}
impl<R: Image> Statement<R> {
    fn new(
        mut t: Transcript,
        key: G1,
        inputs: &[R],
        outputs: &[R],
        alternatives: Vec<Vec<R>>,
    ) -> Self {
        t.add(R::DOMAIN);
        for rows in [inputs, outputs] {
            t.number(rows.len());
            for &row in rows {
                row.encode(&mut t);
            }
        }
        t.number(alternatives.len());
        t.number(alternatives[0].len());
        Self {
            t,
            alternatives,
            key,
        }
    }
    pub(crate) fn cast(t: Transcript, key: G1, c: R, labels: &[R]) -> Self {
        let options = labels.iter().map(|&m| vec![c.minus(m)]).collect();
        Self::new(t, key, labels, &[c], options)
    }
    pub(crate) fn switch(t: Transcript, key: G1, inputs: [R; 2], outputs: [R; 2]) -> Self {
        let options = [false, true]
            .map(|swap| {
                let b = usize::from(swap);
                vec![outputs[0].minus(inputs[b]), outputs[1].minus(inputs[1 - b])]
            })
            .into();
        Self::new(t, key, &inputs, &outputs, options)
    }
    pub(crate) fn prove(
        &self,
        chosen: usize,
        witness: &[R::Witness],
        rng: &mut impl Read,
    ) -> io::Result<Proof<R::Witness>> {
        if self
            .alternatives
            .get(chosen)
            .is_none_or(|rows| rows.len() != witness.len())
        {
            return Err(invalid("proof witness shape"));
        }
        let mut t = self.t.clone();
        let mut proof = Vec::with_capacity(self.alternatives.len());
        let mut simulated_sum = Scalar::zero();
        for (i, rows) in self.alternatives.iter().enumerate() {
            let is_real = i == chosen;
            let e = if is_real {
                Scalar::zero()
            } else {
                random_scalar(rng)?
            };
            let mut z = Vec::with_capacity(rows.len());
            for &target in rows {
                let mask = R::Witness::draw(rng)?;
                let image = R::map(self.key, mask);
                if is_real {
                    image
                } else {
                    image.minus(target.times(e))
                }
                .encode(&mut t);
                z.push(mask);
            }
            simulated_sum += e;
            proof.push(Branch { e, z });
        }
        let real = &mut proof[chosen];
        real.e = t.challenge() - simulated_sum;
        for (z, &w) in real.z.iter_mut().zip(witness) {
            *z = z.respond(real.e, w);
        }
        Ok(proof)
    }
    pub(crate) fn verify(&self, p: &[Branch<R::Witness>]) -> io::Result<()> {
        if p.len() != self.alternatives.len() {
            return Err(invalid("proof branch count"));
        }
        let mut t = self.t.clone();
        let mut sum = Scalar::zero();
        for (branch, targets) in p.iter().zip(&self.alternatives) {
            if targets.len() != branch.z.len() {
                return Err(invalid("proof lane count"));
            }
            sum += branch.e;
            for (&target, &z) in targets.iter().zip(&branch.z) {
                R::map(self.key, z)
                    .minus(target.times(branch.e))
                    .encode(&mut t);
            }
        }
        if t.challenge() != sum {
            return Err(invalid("invalid representation proof"));
        }
        Ok(())
    }
}
