use super::*;
use crate::archive::{Cast, Header, board_pin};
use crate::group::{
    Blinding, Cipher, Coins, Digest, ElectionBase, Image, Transcript, context, field, g1, g2,
    mul_g, mul_h, random_below, random_scalar, vote_base,
};
use crate::proof::Statement;
use bls12_381::{G1Projective as G1, G2Affine, G2Projective as G2, Scalar};
use std::io::{self, Cursor, Read};
use std::sync::OnceLock;

// Determinism is confined to tests. Production sources come from the OS or the supplied tape.
pub(crate) struct TestTape {
    seed: u8,
    counter: u64,
    block: Cursor<Vec<u8>>,
}
impl TestTape {
    pub(crate) fn new(seed: u8) -> Self {
        Self {
            seed,
            counter: 0,
            block: Cursor::new(vec![]),
        }
    }
}
impl Read for TestTape {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.block.position() == self.block.get_ref().len() as u64 {
            let mut t = Transcript::new(b"test-only entropy");
            t.add(&[self.seed]);
            t.add(&self.counter.to_le_bytes());
            self.counter += 1;
            self.block = Cursor::new(t.digest().to_vec());
        }
        self.block.read(out)
    }
}
fn sample() -> &'static (Vec<u8>, Receipt) {
    static FIXTURE: OnceLock<(Vec<u8>, Receipt)> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut out = Vec::new();
        let (pin, t) =
            run_synthetic_with_entropy(&[2, 1, 2], 3, &mut out, TestTape::new(41)).unwrap();
        assert_eq!(t.counts, [1, 2, 0]);
        (out, pin)
    })
}
fn start_end(archive: &[u8]) -> (usize, BoardPin) {
    let mut r = Cursor::new(archive);
    let h = Header::read(&mut r).unwrap();
    let casts = (0..h.padded())
        .map(|i| Cast::read(&mut r, h.allowed(i).count()).unwrap())
        .collect::<Vec<_>>();
    (r.position() as usize, board_pin(h, &casts))
}

#[test]
fn exact_scalar_and_permutation_rejection() {
    let mut tape = vec![255u8; 32];
    let mut good = [0u8; 32];
    good[0] = 17;
    tape.extend(good);
    assert_eq!(
        random_scalar(&mut tape.as_slice()).unwrap(),
        Scalar::from(17u64)
    );
    let mut u = vec![0; 8];
    u.extend(5u64.to_le_bytes());
    assert_eq!(random_below(&mut u.as_slice(), 3).unwrap(), 2);
    assert!(field(&mut [255u8; 32].as_slice()).is_err());
    assert!(g1(&mut [0u8; 48].as_slice()).is_err());
    assert!(g2(&mut [0u8; 96].as_slice()).is_err());
}
#[test]
fn accelerated_bases_match_reference_multiplication() {
    let mut tape = TestTape::new(99);
    let mut x = vec![
        Scalar::zero(),
        Scalar::one(),
        -Scalar::one(),
        Scalar::from(16u64),
        Scalar::from(255u64),
    ];
    x.extend((0..12).map(|_| random_scalar(&mut tape).unwrap()));
    for k in x {
        assert_eq!(mul_g(k), G1::generator() * k);
        assert_eq!(mul_h(k), G2::generator() * k);
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
#[test]
fn independent_rfc_vectors() {
    assert_eq!(
        hex(blake2b_simd::blake2b(b"abc").as_bytes()),
        concat!(
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1",
            "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        )
    );
    let xyz = G2Affine::from(vote_base()).to_uncompressed();
    // Independent y.c1 and y.c0 coordinates from RFC 9380 J.10.1.
    assert_eq!(
        hex(&xyz[96..]),
        concat!(
            "12424ac32561493f3fe3c260708a12b7c620e7be00099a974e259ddc7d1f6395c3c811cdd19f1e8dbf3e9ecfdcbab8d6",
            "0503921d7f6a12805e72940b963c0cf3471c7b2a524950ca195d11062ee75ec076daf2d4bc358c4b190c0c98064fdd92"
        )
    );
}
#[test]
fn honest_odd_election_has_exact_size_and_tally() {
    let (a, pin) = sample();
    assert_eq!(a.len(), 8273);
    assert_eq!(verify(&a[..], pin).unwrap().counts, [1, 2, 0]);
}
#[test]
fn wrong_pin_magic_count_and_truncation() {
    let (a, p) = sample();
    let mut wrong = *p;
    wrong.input[0] ^= 1;
    assert!(verify(&a[..], &wrong).is_err());
    let mut later = *p;
    later.publication[0] ^= 1;
    assert!(verify(&a[..], &later).is_err());
    for end in [0, 8, 140, 142, 800, a.len() - 1] {
        assert!(verify(&a[..end], p).is_err());
    }
    for idx in [0, 8, 12, 13] {
        let mut v = a.clone();
        v[idx] ^= 128;
        assert!(verify(&v[..], p).is_err());
    }
    let mut extra = a.clone();
    extra.push(0);
    assert!(verify(&extra[..], p).is_err());
}
#[test]
fn mutated_cast_still_rejects_under_its_recomputed_pin() {
    let (a, _) = sample();
    let mut v = a.clone();
    v[141 + 96] ^= 1;
    let (_, p) = start_end(&v);
    assert!(crate::election::verify(&v[..], &p).is_err());
}
#[test]
fn rejects_substituted_and_reordered_switches_and_openings() {
    let (a, p) = sample();
    let (start, _) = start_end(a);
    assert_eq!(
        crate::election::verify(&a[..], &p.input).unwrap().counts,
        [1, 2, 0]
    );
    let rejects = |bytes: &[u8], expected: &str| {
        let error = crate::election::verify(bytes, &p.input).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), expected);
    };
    // Each switch encodes two 96-byte commitments followed by six 32-byte scalars.
    let switch_bytes = 2 * 96 + 6 * 32;
    let first_challenge = start + 2 * 96;
    let challenge = first_challenge..first_challenge + 32;
    let mut v = a.clone();
    let changed = field(&mut &v[challenge.clone()]).unwrap() + Scalar::one();
    v[challenge].copy_from_slice(&changed.to_bytes());
    rejects(&v, "invalid representation proof");

    let mut v = a.clone();
    let (left, right) = v[start..start + 2 * switch_bytes].split_at_mut(switch_bytes);
    left.swap_with_slice(right);
    rejects(&v, "invalid representation proof");

    // The last opening is a one-byte label followed by a compressed G1 point.
    let mut v = a.clone();
    let last = v.len() - (1 + 48);
    v[last] = if v[last] == 1 { 2 } else { 1 };
    rejects(&v, "invalid final opening");

    let mut v = a.clone();
    let opening = g1(&mut &v[last + 1..]).unwrap();
    let different = bls12_381::G1Affine::from(opening + G1::generator()).to_compressed();
    v[last + 1..].copy_from_slice(&different);
    rejects(&v, "invalid final opening");
}
#[test]
fn real_slots_and_padding_have_disjoint_policies() {
    for votes in [&[][..], &[0][..], &[4][..]] {
        let mut out = Vec::new();
        assert!(run_synthetic_with_entropy(votes, 3, &mut out, TestTape::new(2)).is_err());
        assert!(out.is_empty());
    }
    assert!(Header::check_size(MAX_BALLOTS + 1, 3).is_err());
    assert!(Header::check_size(1, MAX_CHOICES + 1).is_err());
    assert!(run_synthetic_with_entropy(&[1], 2, Vec::new(), io::empty()).is_err());
}
#[test]
fn private_cast_proof_covers_every_cipher_coordinate_and_context() {
    let mut rng = TestTape::new(3);
    let base = ElectionBase::new(mul_g(Scalar::from(11u64)));
    let key = &base;
    let w = Blinding::draw(&mut rng).unwrap();
    let labels = [Cipher::label(1), Cipher::label(2)];
    let c = Cipher::map(key, w).plus(labels[1]);
    let pin: Digest = [5; 64];
    let pos = |i| context(b"cast", &pin, &[i]);
    let s = Statement::cast(pos(0), key, c, &labels);
    let p = s.prove(1, &[w], &mut rng).unwrap();
    s.verify(&p).unwrap();
    for bad in [
        Cipher {
            a: c.a + G1::generator(),
            ..c
        },
        Cipher {
            b: c.b + G1::generator(),
            ..c
        },
        Cipher {
            d: c.d + G2::generator(),
            ..c
        },
    ] {
        assert!(
            Statement::cast(pos(0), key, bad, &labels)
                .verify(&p)
                .is_err()
        );
    }
    assert!(Statement::cast(pos(1), key, c, &labels).verify(&p).is_err());
    assert!(s.prove(9, &[w], &mut rng).is_err());
    let other = ElectionBase::new(mul_g(Scalar::from(19u64)));
    assert!(
        Statement::cast(pos(0), &other, c, &labels)
            .verify(&p)
            .is_err()
    );
    assert!(
        Statement::cast(pos(0), key, c, &[Cipher::label(0), labels[0]])
            .verify(&p)
            .is_err()
    );
}
#[test]
fn private_switch_enforces_common_order_and_two_distinct_inputs() {
    let mut rng = TestTape::new(4);
    let base = ElectionBase::new(mul_g(Scalar::from(9u64)));
    let key = &base;
    let pin = [6; 64];
    let inputs =
        [1, 2].map(|v| Cipher::map(key, Blinding::draw(&mut rng).unwrap()).plus(Cipher::label(v)));
    let w = [
        Blinding::draw(&mut rng).unwrap(),
        Blinding::draw(&mut rng).unwrap(),
    ];
    let out = [
        inputs[1].plus(Cipher::map(key, w[0])),
        inputs[0].plus(Cipher::map(key, w[1])),
    ];
    let pos = || context(b"switch", &pin, &[0, 1, 0]);
    let s = Statement::switch(pos(), key, inputs, out);
    let p = s.prove(1, &w, &mut rng).unwrap();
    s.verify(&p).unwrap();
    let mutated = [
        out[0],
        Cipher {
            a: out[0].a,
            ..out[1]
        },
    ];
    assert!(
        Statement::switch(pos(), key, inputs, mutated)
            .verify(&p)
            .is_err()
    );
    let duplicate = [
        inputs[1].plus(Cipher::map(key, w[0])),
        inputs[1].plus(Cipher::map(key, w[1])),
    ];
    let s = Statement::switch(pos(), key, inputs, duplicate);
    assert!(s.verify(&s.prove(1, &w, &mut rng).unwrap()).is_err());
}
#[test]
fn end_of_input_or_writer_failure_never_returns_completed_run() {
    struct Broken;
    impl io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("test failure"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    assert!(run_synthetic_with_entropy(&[1], 2, Broken, TestTape::new(5)).is_err());
    assert!(matches!(
        run_synthetic_with_entropy(&[1], 2, io::sink(), io::empty()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof
    ));
}

#[test]
fn public_or_proof_branch_distribution_in_small_field() {
    // Exhaust all independent coins in F5 for the two witnesses of the same
    // public OR statement. The Fiat–Shamir function is fixed in both worlds.
    fn hist(real: usize) -> std::collections::BTreeMap<[i32; 4], usize> {
        let mut counts = std::collections::BTreeMap::new();
        let witness = [2, 4];
        let fake = 1 - real;
        let modp = |v: i32| v.rem_euclid(5);
        for nonce in 0..5 {
            for e_fake in 0..5 {
                for z_fake in 0..5 {
                    let mut a = [0, 0];
                    let mut e = [0, 0];
                    let mut z = [0, 0];
                    a[real] = nonce;
                    a[fake] = modp(z_fake - e_fake * witness[fake]);
                    let h = modp(2 * a[0] * a[1] + a[0] + 3 * a[1] + 1);
                    e[fake] = e_fake;
                    e[real] = modp(h - e_fake);
                    z[fake] = z_fake;
                    z[real] = modp(nonce + e[real] * witness[real]);
                    *counts.entry([e[0], e[1], z[0], z[1]]).or_default() += 1;
                }
            }
        }
        counts
    }
    assert_eq!(hist(0), hist(1));
}

#[test]
fn same_real_curve_transcript_from_both_witnesses() {
    // Choose test labels with known logs to H so both cast witnesses are available.
    let labels = [mul_h(Scalar::from(1u64)), mul_h(Scalar::from(4u64))];
    let d = mul_h(Scalar::from(6u64));
    let witnesses = [Scalar::from(5u64), Scalar::from(2u64)];
    let base = ElectionBase::new(G1::generator());
    let st = Statement::cast(context(b"cast", &[3; 64], &[0]), &base, d, &labels);
    let a = st
        .prove(0, &[witnesses[0]], &mut TestTape::new(51))
        .unwrap();
    let mut tape = Vec::new();
    for scalar in [a[0].e, a[0].z[0], a[1].z[0] - a[1].e * witnesses[1]] {
        tape.extend(scalar.to_bytes());
    }
    let b = st.prove(1, &[witnesses[1]], &mut tape.as_slice()).unwrap();
    st.verify(&a).unwrap();
    st.verify(&b).unwrap();
    for (x, y) in a.iter().zip(b) {
        assert_eq!(x.e, y.e);
        assert_eq!(x.z, y.z);
    }
}
#[test]
fn checked_decoders_reject_on_curve_points_outside_the_subgroup() {
    use bls12_381::G1Affine;
    let mut raw = [0; 48];
    raw[0] = 0x80;
    assert!(bool::from(
        G1Affine::from_compressed_unchecked(&raw).is_some()
    ));
    assert!(g1(&mut raw.as_slice()).is_err());
    let mut raw = [0; 96];
    raw[0] = 0x80;
    for x in 1..=255 {
        raw[95] = x;
        if let Some(p) = Option::<G2Affine>::from(G2Affine::from_compressed_unchecked(&raw))
            && !bool::from(p.is_torsion_free())
        {
            assert!(g2(&mut raw.as_slice()).is_err());
            return;
        }
    }
    panic!("expected a non-subgroup point in the independent test range");
}

#[test]
fn pathological_entropy_fails_in_bounded_time() {
    assert!(random_scalar(&mut io::repeat(255)).is_err());
    assert!(random_below(&mut io::repeat(0), 3).is_err());
    assert!(run_synthetic_with_entropy(&[1], 2, Vec::new(), io::repeat(0)).is_err());
}

#[test]
fn every_fisher_yates_choice_trace_gives_a_different_permutation() {
    use std::collections::BTreeSet;
    for n in 2..=7usize {
        let count: usize = (1..=n).product();
        let mut seen = BTreeSet::new();
        for trace in 0..count {
            let mut index = trace;
            let mut tape = Vec::with_capacity(8 * (n - 1));
            for bound in (2..=n).rev() {
                let choice = index % bound;
                index /= bound;
                // A representative with this residue in the accepted range.
                tape.extend_from_slice(&((bound + choice) as u64).to_le_bytes());
            }
            let perm = crate::routing::permutation(n, &mut tape.as_slice()).unwrap();
            assert!(seen.insert(perm));
        }
        assert_eq!(seen.len(), count);
    }
}

#[test]
fn smallest_election_and_exact_power_verify_with_two_choices() {
    for votes in [&[1][..], &[2, 1, 2, 2]] {
        let mut archive = Vec::new();
        let (pins, tally) =
            run_synthetic_with_entropy(votes, 2, &mut archive, TestTape::new(21)).unwrap();
        assert_eq!(verify(archive.as_slice(), &pins).unwrap(), tally);
        assert_eq!(tally.counts[0], 1);
        assert_eq!(tally.counts[1], votes.len() - 1);
    }
}

#[test]
fn verifier_retries_an_interrupted_eof_probe() {
    struct InterruptedEof<'a> {
        data: &'a [u8],
        fired: bool,
    }
    impl Read for InterruptedEof<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.data.is_empty() && !self.fired {
                self.fired = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.data.read(buf)
        }
    }
    let (archive, pins) = sample();
    let source = InterruptedEof {
        data: archive,
        fired: false,
    };
    assert_eq!(verify(source, pins).unwrap().counts, [1, 2, 0]);
}

#[test]
fn same_real_curve_switch_proof_from_both_permutations() {
    // In this fixture the discrete logs are known for both two-lane branches.
    let scalar = Scalar::from;
    let input = [mul_h(scalar(1u64)), mul_h(scalar(4u64))];
    let output = [mul_h(scalar(10u64)), mul_h(scalar(20u64))];
    let straight = [scalar(9u64), scalar(16u64)];
    let cross = [scalar(6u64), scalar(19u64)];
    let base = ElectionBase::new(G1::generator());
    let s = Statement::switch(
        context(b"switch", &[24; 64], &[0, 0, 0]),
        &base,
        input,
        output,
    );
    let first = s.prove(0, &straight, &mut TestTape::new(91)).unwrap();
    let mut tape = Vec::new();
    tape.extend(first[0].e.to_bytes());
    for &z in &first[0].z {
        tape.extend(z.to_bytes());
    }
    for (&z, w) in first[1].z.iter().zip(cross) {
        tape.extend((z - first[1].e * w).to_bytes());
    }
    let second = s.prove(1, &cross, &mut tape.as_slice()).unwrap();
    s.verify(&first).unwrap();
    s.verify(&second).unwrap();
    for (a, b) in first.iter().zip(second) {
        assert_eq!(a.e, b.e);
        assert_eq!(a.z, b.z);
    }
}
