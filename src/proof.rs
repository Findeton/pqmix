use crate::group::{Coins, ElectionBase, Image, Transcript, invalid, random_scalar};
use bls12_381::Scalar;
use std::io::{self, Read};
use subtle::{ConditionallySelectable, ConstantTimeEq};

#[derive(Clone)]
pub(crate) struct Branch<W> {
    pub e: Scalar,
    pub z: Vec<W>,
}
pub(crate) type Proof<W> = Vec<Branch<W>>;

// A branch contains one linear equation per lane. A common branch challenge
// forces both outputs of a switch to use the same straight/cross decision.
pub(crate) struct Statement<'a, R> {
    t: Transcript,
    alternatives: Vec<Vec<R>>,
    key: &'a ElectionBase,
}
impl<'a, R: Image> Statement<'a, R> {
    fn new(
        mut t: Transcript,
        key: &'a ElectionBase,
        inputs: &[R],
        outputs: &[R],
        alternatives: Vec<Vec<R>>,
    ) -> Self {
        t.add(R::DOMAIN);
        R::bind_key(&mut t, key);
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
    pub(crate) fn cast(t: Transcript, key: &'a ElectionBase, c: R, labels: &[R]) -> Self {
        let options = labels.iter().map(|&m| vec![c.minus(m)]).collect();
        Self::new(t, key, labels, &[c], options)
    }
    pub(crate) fn switch(
        t: Transcript,
        key: &'a ElectionBase,
        inputs: [R; 2],
        outputs: [R; 2],
    ) -> Self {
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
        let alternatives = self.alternatives.len();
        if chosen >= alternatives || self.alternatives[0].len() != witness.len() {
            return Err(invalid("proof witness shape"));
        }

        // Draw one simulated challenge for each branch other than the chosen one. Move the
        // zero placeholder from the last branch to the chosen one with a scan.
        let mut challenges = Vec::with_capacity(alternatives);
        let mut last = Scalar::zero();
        for i in 0..alternatives - 1 {
            let mut e = random_scalar(rng)?;
            Scalar::conditional_swap(&mut e, &mut last, (i as u64).ct_eq(&(chosen as u64)));
            challenges.push(e);
        }
        challenges.push(last);

        let mut t = self.t.clone();
        let mut proof = Vec::with_capacity(alternatives);
        let mut simulated_sum = Scalar::zero();
        for (rows, e) in self.alternatives.iter().zip(challenges) {
            let mut z = Vec::with_capacity(rows.len());
            for &target in rows {
                let mask = R::Witness::draw(rng)?;
                R::map(self.key, mask).minus(target.times(e)).encode(&mut t);
                z.push(mask);
            }
            simulated_sum += e;
            proof.push(Branch { e, z });
        }
        let real_challenge = t.challenge() - simulated_sum;
        for (i, branch) in proof.iter_mut().enumerate() {
            let selected = (i as u64).ct_eq(&(chosen as u64));
            let correction = Scalar::conditional_select(&Scalar::zero(), &real_challenge, selected);
            branch.e += correction;
            for (z, &w) in branch.z.iter_mut().zip(witness) {
                *z = z.respond(correction, w);
            }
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
