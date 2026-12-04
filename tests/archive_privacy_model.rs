//! Exhaustive two-ballot model of the public experiment in SECURITY.md.
//! F2 makes it possible to enumerate all independent public-prover coins.
//! One two-lane switch implements the entire permutation on two real ballots.
#[derive(Clone, Copy)]
struct Tape(u32);
impl Tape {
    fn bit(&mut self) -> u8 {
        let bit = (self.0 & 1) as u8;
        self.0 >>= 1;
        bit
    }
}

#[derive(Clone, Copy)]
struct Record(u32);
impl Record {
    fn push(&mut self, bit: u8) {
        self.0 = self.0 * 2 + u32::from(bit);
    }

    // Fix a single deterministic challenge function across both worlds.
    fn challenge(self) -> u8 {
        let x = self.0.wrapping_mul(0x9e37_79b1);
        ((x ^ (x >> 9) ^ (x >> 21)) & 1) as u8
    }
}

fn public_or<const LANES: usize>(
    archive: &mut Record,
    targets: [[u8; LANES]; 2],
    real: usize,
    witness: [u8; LANES],
    tape: &mut Tape,
) {
    let simulated = 1 - real;
    let mut e = [0; 2];
    let mut z = [[0; LANES]; 2];
    let mut announcements = [[0; LANES]; 2];
    e[simulated] = tape.bit();
    for (i, &target) in targets[simulated].iter().enumerate() {
        z[simulated][i] = tape.bit();
        announcements[simulated][i] = z[simulated][i] ^ (e[simulated] & target);
        announcements[real][i] = tape.bit();
    }
    let mut first = *archive;
    for &bit in announcements.iter().flatten() {
        first.push(bit);
    }
    e[real] = first.challenge() ^ e[simulated];
    for (i, &secret) in witness.iter().enumerate() {
        z[real][i] = announcements[real][i] ^ (e[real] & secret);
    }

    // Recompute the announcements as a verifier, then encode the proof itself.
    let mut check = *archive;
    for branch in 0..2 {
        archive.push(e[branch]);
        for (&response, &target) in z[branch].iter().zip(&targets[branch]) {
            check.push(response ^ (e[branch] & target));
            archive.push(response);
        }
    }
    assert_eq!(e[0] ^ e[1], check.challenge());
}

fn public_archive(votes: [u8; 2], mut tape: Tape) -> u32 {
    let mut record = Record(1);
    let mut cast = [0; 2];
    let mut openings = [0; 2];

    for (i, &vote) in votes.iter().enumerate() {
        openings[i] = tape.bit();
        cast[i] = vote ^ openings[i];
        record.push(cast[i]);
        let statements = [[cast[i]], [cast[i] ^ 1]];
        public_or(
            &mut record,
            statements,
            usize::from(vote),
            [openings[i]],
            &mut tape,
        );
    }

    let cross = usize::from(tape.bit());
    let blinds = [tape.bit(), tape.bit()];
    let output = [cast[cross] ^ blinds[0], cast[1 - cross] ^ blinds[1]];
    for &d in &output {
        record.push(d);
    }
    let statements = [
        [output[0] ^ cast[0], output[1] ^ cast[1]],
        [output[0] ^ cast[1], output[1] ^ cast[0]],
    ];
    public_or(&mut record, statements, cross, blinds, &mut tape);
    for (lane, &d) in output.iter().enumerate() {
        let source = lane ^ cross;
        let label = votes[source];
        let opening = openings[source] ^ blinds[lane];
        assert_eq!(d, label ^ opening);
        record.push(label);
        record.push(opening);
    }
    assert_eq!(tape.0, 0);
    record.0
}

#[test]
fn every_record_has_equal_multiplicity_for_both_vote_orders() {
    // Two one-lane casts each consume four bits. The permutation, its two
    // fresh masks, and the joint two-lane proof consume the other eight.
    fn distribution(votes: [u8; 2]) -> Vec<u32> {
        let mut records: Vec<_> = (0..1 << 16)
            .map(|bits| public_archive(votes, Tape(bits)))
            .collect();
        records.sort_unstable();
        records
    }
    let left = distribution([0, 1]);
    let right = distribution([1, 0]);
    assert_eq!(left, right);
    // Constant or accidentally truncated serialization would make a weak test.
    assert!(left[0] != left[left.len() - 1]);
}
