//! Exact arbitrary-size permutation of authenticated ML-KEM envelope openings.
use crate::cast::context_prefix;
use crate::circuit::{Bit, Byte, Circuit};
use crate::symmetric::{aes256_gcm_open, sha384};
use pqmix_relation::{self as rel, Hash, Opening};
use std::collections::HashSet;

type Result<T> = std::result::Result<T, &'static str>;
pub type DigestWires = [Byte; 48];
const DOMAIN: &[u8] = b"pqmix/specialized/v1/batch-stage/ml-kem-1024/sha384/waksman\0";
const COMMIT: &[u8] = b"pqmix/committed-envelope/v1/commit";

fn supported(n: usize) -> Result<()> {
    if (1..=rel::MAX_BALLOTS as usize).contains(&n) {
        Ok(())
    } else {
        Err("batch count outside 1..=100000")
    }
}

/// Exact switch count for an admitted batch (plus the empty network at zero).
pub fn switch_count(n: usize) -> usize {
    assert!(n <= rel::MAX_BALLOTS as usize, "unsupported network size");
    if n < 2 {
        return 0;
    }
    let m = n.next_power_of_two();
    n * m.ilog2() as usize - m + 1
}

// Paired inputs and paired outputs must use opposite recursive subnetworks.
// A dangling odd port uses the upper one. For even n, the final output pair
// goes straight from the two subnetworks. Remaining alternating cycles admit
// either coloring. This computation is on the private prover side.
fn set_color(
    input: usize,
    lower: bool,
    colors: &mut [Option<bool>],
    output_of: &[usize],
    out_to_in: &[usize],
    stack: &mut Vec<(usize, bool)>,
) -> Result<()> {
    stack.push((input, lower));
    while let Some((i, color)) = stack.pop() {
        if let Some(prior) = colors[i] {
            if prior != color {
                return Err("inconsistent switch routing");
            }
            continue;
        }
        colors[i] = Some(color);
        let paired_input = i ^ 1;
        if paired_input < colors.len() {
            stack.push((paired_input, !color));
        }
        let paired_output = output_of[i] ^ 1;
        if paired_output < colors.len() {
            stack.push((out_to_in[paired_output], !color));
        }
    }
    Ok(())
}

fn configure(out_to_in: &[usize], controls: &mut Vec<bool>) -> Result<()> {
    let n = out_to_in.len();
    if n <= 1 {
        return Ok(());
    }
    let mut output_of = vec![0; n];
    for (out, &input) in out_to_in.iter().enumerate() {
        output_of[input] = out;
    }
    let mut colors = vec![None; n];
    let mut stack = Vec::new();
    if n % 2 == 1 {
        set_color(n - 1, false, &mut colors, &output_of, out_to_in, &mut stack)?;
        set_color(
            out_to_in[n - 1],
            false,
            &mut colors,
            &output_of,
            out_to_in,
            &mut stack,
        )?;
    } else {
        set_color(
            out_to_in[n - 2],
            false,
            &mut colors,
            &output_of,
            out_to_in,
            &mut stack,
        )?;
    }
    for i in 0..n {
        if colors[i].is_none() {
            set_color(i, false, &mut colors, &output_of, out_to_in, &mut stack)?;
        }
    }
    let lower = |i: usize| colors[i].expect("every port colored");
    for p in 0..n / 2 {
        controls.push(lower(2 * p));
    }
    let mut top = vec![0; n.div_ceil(2)];
    let mut bottom = vec![0; n / 2];
    for (o, &i) in out_to_in.iter().enumerate() {
        if lower(i) {
            bottom[o / 2] = i / 2;
        } else {
            top[o / 2] = i / 2;
        }
    }
    configure(&top, controls)?;
    configure(&bottom, controls)?;
    for p in 0..(n - 1) / 2 {
        controls.push(lower(out_to_in[2 * p]));
    }
    Ok(())
}

/// Sample a private uniform output-to-input permutation with the OS CSPRNG.
/// Rejection avoids skew from reducing a 32-bit draw modulo the current bound.
pub fn sample_permutation(n: usize) -> Result<Vec<usize>> {
    supported(n)?;
    let mut order: Vec<_> = (0..n).collect();
    let mut random = [0u8; 256];
    let mut pos = random.len();
    for i in (1..n).rev() {
        let bound = (i + 1) as u64;
        let limit = ((1u64 << 32) / bound) * bound;
        loop {
            if pos == random.len() {
                getrandom::getrandom(&mut random).map_err(|_| "OS CSPRNG unavailable")?;
                pos = 0;
            }
            let v = u64::from(u32::from_le_bytes(
                random[pos..pos + 4].try_into().expect("four bytes"),
            ));
            pos += 4;
            if v < limit {
                order.swap(i, (v % bound) as usize);
                break;
            }
        }
    }
    Ok(order)
}

/// The caller supplies its private, uniformly CSPRNG-shuffled output-to-input
/// permutation. Never publish these bits. Uniform independent switches do not
/// sample the uniform permutation distribution.
pub fn waksman_controls(out_to_in: &[usize]) -> Result<Vec<bool>> {
    supported(out_to_in.len())?;
    let mut seen = vec![false; out_to_in.len()];
    for &i in out_to_in {
        if i >= seen.len() || std::mem::replace(&mut seen[i], true) {
            return Err("invalid output-to-input permutation");
        }
    }
    let mut controls = Vec::with_capacity(switch_count(out_to_in.len()));
    configure(out_to_in, &mut controls)?;
    Ok(controls)
}

// At each split, even physical positions feed the upper subnetwork and odd
// positions feed the lower one. Recursing on (start,stride) routes in place:
// even a 100,000-row topology needs no second vector of digest wires.
fn network<T, S: Copy>(
    n: usize,
    start: usize,
    stride: usize,
    controls: &mut std::slice::Iter<'_, S>,
    rows: &mut [T],
    exchange: &mut impl FnMut(S, &mut T, &mut T),
) {
    if n < 2 {
        return;
    }
    fn layer<T, S: Copy>(
        n_pairs: usize,
        start: usize,
        stride: usize,
        controls: &mut std::slice::Iter<'_, S>,
        rows: &mut [T],
        exchange: &mut impl FnMut(S, &mut T, &mut T),
    ) {
        for p in 0..n_pairs {
            let i = start + 2 * stride * p;
            let (left, right) = rows.split_at_mut(i + stride);
            exchange(
                *controls.next().expect("checked network size"),
                &mut left[i],
                &mut right[0],
            );
        }
    }
    layer(n / 2, start, stride, controls, rows, exchange);
    network(n.div_ceil(2), start, 2 * stride, controls, rows, exchange);
    network(n / 2, start + stride, 2 * stride, controls, rows, exchange);
    layer((n - 1) / 2, start, stride, controls, rows, exchange);
}

fn route_in_place(c: &mut Circuit, inputs: &mut [DigestWires], controls: &[Bit]) -> Result<()> {
    supported(inputs.len())?;
    if controls.len() != switch_count(inputs.len()) {
        return Err("incorrect private switch count");
    }
    let mut cursor = controls.iter();
    network(
        inputs.len(),
        0,
        1,
        &mut cursor,
        inputs,
        &mut |select, left, right| {
            for (a, b) in left.iter_mut().flatten().zip(right.iter_mut().flatten()) {
                let difference = c.xor(*a, *b);
                let delta = c.and(select, difference);
                *a = c.xor(*a, delta);
                *b = c.xor(*b, delta);
            }
        },
    );
    debug_assert!(cursor.next().is_none());
    Ok(())
}

pub fn route_digests(
    c: &mut Circuit,
    inputs: &[DigestWires],
    controls: &[Bit],
) -> Result<Vec<DigestWires>> {
    let mut out = inputs.to_vec();
    route_in_place(c, &mut out, controls)?;
    Ok(out)
}

fn scan(session: &[u8; 32], board: u8, count: u32, records: &[u8]) -> Result<(Hash, Vec<Hash>)> {
    let width = rel::board_width(board)?;
    let n = count as usize;
    supported(n)?;
    if records.len() != n * width {
        return Err("wrong fixed-width board length");
    }
    let mut headers = HashSet::new();
    let mut digests = Vec::with_capacity(n);
    let mut nodes = Vec::with_capacity(n.next_power_of_two());
    for (i, row) in records.chunks_exact(width).enumerate() {
        if board < 3 && !headers.insert(rel::hash(&[&row[..rel::KEY_BYTES]])) {
            return Err("duplicate nonterminal KEM header");
        }
        let h = rel::hash(&[row]);
        digests.push(h);
        nodes.push(rel::leaf(session, board, count, i as u32, &h));
    }
    for i in n..n.next_power_of_two() {
        nodes.push(rel::pad(session, board, count, i as u32));
    }
    while nodes.len() > 1 {
        let half = nodes.len() / 2;
        for i in 0..half {
            nodes[i] = rel::node(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        nodes.truncate(half);
    }
    Ok((nodes[0], digests))
}

pub fn board_root(session: &[u8; 32], board: u8, count: u32, records: &[u8]) -> Result<Hash> {
    Ok(scan(session, board, count, records)?.0)
}

pub fn stage_anchor(roster: &Hash, stage: u8, count: u32, input: &Hash, output: &Hash) -> Hash {
    rel::hash(&[
        b"pqmix/board/v1/stage",
        roster,
        &count.to_be_bytes(),
        &[stage],
        input,
        output,
    ])
}

/// Public board snapshot. External authentication of the pins, acceptance of
/// all preceding phases and single-use honest role state are protocol gates.
pub struct FrozenStage<'a> {
    session: [u8; 32],
    roster: Hash,
    stage_key_id: Hash,
    stage: u8,
    count: u32,
    predecessor: &'a [u8],
    predecessor_root: Hash,
    successor_root: Hash,
    output_digests: Vec<Hash>,
}

impl<'a> FrozenStage<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session: &[u8; 32],
        key_ids: &[Hash; 6],
        tag_commitments: &[Hash; 3],
        stage: u8,
        count: u32,
        predecessor: &'a [u8],
        successor: &[u8],
        registered_roster: &Hash,
        authenticated_stage_anchor: &Hash,
    ) -> Result<Self> {
        if stage >= 3 {
            return Err("invalid mixer stage");
        }
        if key_ids.iter().collect::<HashSet<_>>().len() != 6 {
            return Err("six distinct registered recipient keys required");
        }
        let roster = rel::roster_digest(session, key_ids, tag_commitments);
        if &roster != registered_roster {
            return Err("registered roster mismatch");
        }
        let (predecessor_root, _) = scan(session, stage, count, predecessor)?;
        let (successor_root, output_digests) = scan(session, stage + 1, count, successor)?;
        if stage_anchor(&roster, stage, count, &predecessor_root, &successor_root)
            != *authenticated_stage_anchor
        {
            return Err("authenticated stage anchor mismatch");
        }
        Ok(Self {
            session: *session,
            roster,
            stage_key_id: key_ids[stage as usize],
            stage,
            count,
            predecessor,
            predecessor_root,
            successor_root,
            output_digests,
        })
    }

    pub fn statement(&self) -> Vec<u8> {
        [
            DOMAIN,
            self.session.as_slice(),
            &self.roster,
            &self.count.to_be_bytes(),
            &[self.stage],
            &self.predecessor_root,
            &self.successor_root,
        ]
        .concat()
    }
}

fn equals_public(c: &mut Circuit, bytes: &[Byte], expected: &[u8], mut ok: Bit) -> Bit {
    debug_assert_eq!(bytes.len(), expected.len());
    for (byte, &rhs) in bytes.iter().zip(expected) {
        for (i, &bit) in byte.iter().enumerate() {
            let equal = if (rhs >> i) & 1 == 1 { bit } else { c.not(bit) };
            ok = c.and(ok, equal);
        }
    }
    ok
}

/// The proof statement includes `frozen.statement()`; the verifier rebuilds
/// this circuit independently with equal-length dummy openings and switch bits.
/// Witness values do not choose any gate, memory address or public output.
pub fn predicate(
    c: &mut Circuit,
    frozen: &FrozenStage<'_>,
    openings: &[Opening],
    controls: &[bool],
) -> Result<Bit> {
    let n = frozen.count as usize;
    if openings.len() != n || controls.len() != switch_count(n) {
        return Err("incorrect opening or switch witness length");
    }
    let prefix = context_prefix(&frozen.session, &frozen.stage_key_id, frozen.stage as usize)?;
    let width = rel::board_width(frozen.stage)?;
    let mut valid = c.constant(true);
    let mut digests = Vec::with_capacity(n);
    for (row, private) in frozen.predecessor.chunks_exact(width).zip(openings) {
        // The entire predecessor row and the registered role key are public.
        let ctx = rel::hash(&[&prefix, &row[..rel::KEY_BYTES]]);
        let secret: [Byte; 64] = std::array::from_fn(|i| c.input_byte(private[i]));
        let mut commitment_message = c.bytes(COMMIT);
        commitment_message.extend(c.bytes(&ctx));
        commitment_message.extend(secret);
        let opening_digest = sha384(c, &commitment_message);
        let start = rel::KEY_BYTES;
        valid = equals_public(c, &opening_digest, &row[start..start + 48], valid);
        let key = secret[..32].try_into().expect("fixed AES key width");
        let nonce: [Byte; 12] = std::array::from_fn(|i| c.byte(row[start + 48 + i]));
        let body_end = width - 16;
        let encrypted = c.bytes(&row[start + 60..body_end]);
        let tag: [Byte; 16] = std::array::from_fn(|i| c.byte(row[body_end + i]));
        let aad = c.bytes(&ctx);
        let (plaintext, tag_ok) = aes256_gcm_open(c, key, &nonce, &aad, &encrypted, &tag);
        valid = c.and(valid, tag_ok);
        digests.push(sha384(c, &plaintext));
    }
    let switches: Vec<_> = controls.iter().map(|&setting| c.input(setting)).collect();
    route_in_place(c, &mut digests, &switches)?;
    for (digest, expected) in digests.iter().zip(&frozen.output_digests) {
        valid = equals_public(c, digest, expected, valid);
    }
    Ok(valid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{kem::KeyExport, DecapsulationKey1024, Seed};

    fn native_route(order: &[usize]) -> Vec<usize> {
        let controls = waksman_controls(order).unwrap();
        assert_eq!(controls.len(), switch_count(order.len()));
        let mut indices: Vec<_> = (0..order.len()).collect();
        let mut it = controls.iter();
        network(
            indices.len(),
            0,
            1,
            &mut it,
            &mut indices,
            &mut |cross, a, b| {
                if cross {
                    std::mem::swap(a, b)
                }
            },
        );
        assert!(it.next().is_none());
        indices
    }

    fn next_permutation(p: &mut [usize]) -> bool {
        let Some(i) = (1..p.len()).rfind(|&i| p[i - 1] < p[i]) else {
            return false;
        };
        let j = (i..p.len()).rfind(|&j| p[i - 1] < p[j]).unwrap();
        p.swap(i - 1, j);
        p[i..].reverse();
        true
    }

    #[test]
    fn every_permutation_through_eight_and_full_capacity_route() {
        let mut tested = 0;
        for n in 1..=8 {
            let mut order: Vec<_> = (0..n).collect();
            loop {
                assert_eq!(native_route(&order), order);
                tested += 1;
                if !next_permutation(&mut order) {
                    break;
                }
            }
        }
        assert_eq!(tested, 46_233);
        let order = sample_permutation(100_000).unwrap();
        assert_eq!(switch_count(order.len()), 1_568_929);
        assert_eq!(native_route(&order), order);
        assert!(waksman_controls(&[1, 1]).is_err());
        assert!(waksman_controls(&[0, 2]).is_err());
        assert!(waksman_controls(&[]).is_err());
        assert!(sample_permutation(100_001).is_err());
    }

    #[test]
    fn boolean_network_routes_all_384_bits_and_has_exact_cost() {
        let n = 7;
        let order = [4, 6, 2, 0, 3, 5, 1];
        let mut c = Circuit::new();
        let clear: Vec<Hash> = (0..n)
            .map(|i| rel::hash(&[b"fixed routing test", &[i as u8]]))
            .collect();
        let input: Vec<DigestWires> = clear
            .iter()
            .map(|h| std::array::from_fn(|j| c.input_byte(h[j])))
            .collect();
        let controls: Vec<_> = waksman_controls(&order)
            .unwrap()
            .into_iter()
            .map(|b| c.input(b))
            .collect();
        let before = c.counts();
        let output = route_digests(&mut c, &input, &controls).unwrap();
        let after = c.counts();
        for (bits, &expected) in output.iter().zip(&order) {
            assert_eq!(bits.map(|b| c.reveal_byte(b)), clear[expected]);
        }
        assert_eq!(after.ands - before.ands, (switch_count(n) * 384) as u64);
        assert_eq!(after.xors - before.xors, (switch_count(n) * 3 * 384) as u64);
        assert!(route_digests(&mut c, &input, &controls[1..]).is_err());
    }

    fn random<const N: usize>() -> [u8; N] {
        let mut b = [0; N];
        getrandom::getrandom(&mut b).unwrap();
        b
    }

    struct Fixture {
        session: [u8; 32],
        ids: [Hash; 6],
        commitments: [Hash; 3],
        input: Vec<u8>,
        output: Vec<u8>,
        openings: Vec<Opening>,
        order: Vec<usize>,
        roster: Hash,
        anchor: Hash,
        stage: u8,
        n: u32,
    }
    impl Fixture {
        fn new(stage: u8, n: u32) -> Self {
            let session = random();
            let keys: [Vec<u8>; 6] = std::array::from_fn(|_| {
                DecapsulationKey1024::from_seed(Seed::from(random::<64>()))
                    .encapsulation_key()
                    .to_bytes()
                    .to_vec()
            });
            let pks = keys.each_ref().map(Vec::as_slice);
            let ids = keys.each_ref().map(|k| rel::hash(&[k]));
            let commitments = std::array::from_fn(|s| {
                rel::tag_commitment(&session, s as u8, &random(), &random())
            });
            let mut input = Vec::new();
            let mut peeled = Vec::new();
            let mut openings = Vec::new();
            for i in 0..n {
                let mut vote = [0; 30];
                vote[0] = (i % 3 + 1) as u8;
                let slopes = std::array::from_fn(|_| loop {
                    let v = u16::from_le_bytes(random()) & 511;
                    if v < 257 {
                        break v;
                    }
                });
                let coins = std::array::from_fn(|_| (random(), random()));
                let (mut row, keys) =
                    rel::form_cast(&session, &pks, &vote, &slopes, &coins).unwrap();
                for role in 0..stage as usize {
                    row = rel::open_record(&session, &ids[role], role, &row, &keys[role]).unwrap();
                }
                let s = stage as usize;
                peeled.push(rel::open_record(&session, &ids[s], s, &row, &keys[s]).unwrap());
                openings.push(keys[s]);
                input.extend(row);
            }
            let order = sample_permutation(n as usize).unwrap();
            let output: Vec<u8> = order
                .iter()
                .flat_map(|&i| peeled[i].iter().copied())
                .collect();
            let roster = rel::roster_digest(&session, &ids, &commitments);
            let anchor = stage_anchor(
                &roster,
                stage,
                n,
                &board_root(&session, stage, n, &input).unwrap(),
                &board_root(&session, stage + 1, n, &output).unwrap(),
            );
            Self {
                session,
                ids,
                commitments,
                input,
                output,
                openings,
                order,
                roster,
                anchor,
                stage,
                n,
            }
        }
        fn freeze(&self) -> Result<FrozenStage<'_>> {
            FrozenStage::new(
                &self.session,
                &self.ids,
                &self.commitments,
                self.stage,
                self.n,
                &self.input,
                &self.output,
                &self.roster,
                &self.anchor,
            )
        }
    }

    #[test]
    fn freeze_checks_external_pins_framing_and_all_nonterminal_headers() {
        // The board is immutable through the borrowed predecessor in FrozenStage.
        let mut f = Fixture::new(0, 2);
        assert!(f.freeze().unwrap().statement().starts_with(DOMAIN));
        f.anchor[0] ^= 1;
        assert!(f.freeze().is_err());
        f.anchor[0] ^= 1;
        f.roster[0] ^= 1;
        assert!(f.freeze().is_err());
        f.roster[0] ^= 1;
        f.output.push(0);
        assert!(f.freeze().is_err());
        f.output.pop();
        let w = rel::board_width(1).unwrap();
        f.output.copy_within(0..rel::KEY_BYTES, w);
        assert!(matches!(
            f.freeze(),
            Err("duplicate nonterminal KEM header")
        ));
        let w = rel::board_width(0).unwrap();
        f.input.copy_within(0..rel::KEY_BYTES, w);
        assert!(matches!(
            board_root(&f.session, 0, 2, &f.input),
            Err("duplicate nonterminal KEM header")
        ));
    }

    #[test]
    fn gcm_tag_is_checked_even_when_the_ctr_plaintext_is_unchanged() {
        let mut f = Fixture::new(0, 1);
        let last = f.input.len() - 1;
        f.input[last] ^= 1;
        let src = board_root(&f.session, f.stage, f.n, &f.input).unwrap();
        let dst = board_root(&f.session, f.stage + 1, f.n, &f.output).unwrap();
        f.anchor = stage_anchor(&f.roster, f.stage, f.n, &src, &dst);
        let f_public = f.freeze().unwrap();
        let mut c = Circuit::new();
        let accept = predicate(&mut c, &f_public, &f.openings, &[]).unwrap();
        assert!(!c.observe(accept));
    }

    #[test]
    fn fully_bound_stage_matches_native_envelopes_and_rejects_a_bad_opening() {
        let f = Fixture::new(2, 2);
        let frozen = f.freeze().unwrap();
        let controls = waksman_controls(&f.order).unwrap();
        let mut c = Circuit::new();
        let result = predicate(&mut c, &frozen, &f.openings, &controls).unwrap();
        assert!(c.observe(result));
        let good = c.counts();
        println!(
            "stage=2 ballots=2 full_predicate counts={good:?} size_of_wire={}",
            std::mem::size_of::<Bit>()
        );
        let mut invalid = f.openings.clone();
        // Only the blind changes. Decryption still works under the same AES key.
        invalid[0][63] ^= 1;
        let mut c = Circuit::new();
        let result = predicate(&mut c, &frozen, &invalid, &controls).unwrap();
        assert!(!c.observe(result));
        assert_eq!(good, c.counts());
        // Two valid opening witnesses and an incorrect private ordering.
        let mut c = Circuit::new();
        let result = predicate(&mut c, &frozen, &f.openings, &[!controls[0]]).unwrap();
        assert!(!c.observe(result));
        assert_eq!(good, c.counts());
    }
}

/// Translate one existing *private* synthetic row witness. It must produce
/// exactly the statement for this frozen output, and contain the pinned input
/// bytes at its claimed slot. No receipt or public assertion is produced.
pub fn existing_row_opening(
    frozen: &FrozenStage<'_>,
    output: u32,
    witness: &[u8],
) -> Result<(usize, Opening)> {
    // Prefix: eight-byte magic, R, session, six key IDs, three tag commitments,
    // N, stage, input index, output index, secret tag key and blind.
    const COUNT_AT: usize = 8 + 1 + 32 + 9 * 48;
    const I: usize = COUNT_AT + 4 + 1;
    const O: usize = I + 4;
    const OPEN: usize = O + 4 + 32 + 32;
    const DATA: usize = OPEN + 64;
    let width = rel::board_width(frozen.stage)?;
    let depth = frozen.count.next_power_of_two().ilog2() as usize;
    if output >= frozen.count
        || witness.len() != DATA + width + 2 * depth * 48
        || &witness[..8] != rel::WITNESS_HEADER
        || witness[8] != b'R'
    {
        return Err("invalid legacy private row witness framing");
    }
    let read_u32 =
        |at: usize| u32::from_be_bytes(witness[at..at + 4].try_into().expect("fixed field"));
    if read_u32(COUNT_AT) != frozen.count
        || witness[COUNT_AT + 4] != frozen.stage
        || read_u32(O) != output
    {
        return Err("wrong private row witness context");
    }
    let input = read_u32(I) as usize;
    if input >= frozen.count as usize
        || witness[DATA..DATA + width] != frozen.predecessor[input * width..(input + 1) * width]
    {
        return Err("incorrect witnessed predecessor row");
    }
    let journal = rel::evaluate(witness)?;
    let tag: &Hash = journal
        .get(
            journal
                .len()
                .checked_sub(48)
                .ok_or("short computed row journal")?..,
        )
        .and_then(|s| s.try_into().ok())
        .ok_or("missing computed row tag")?;
    let expected = rel::row_journal(
        &frozen.session,
        &frozen.roster,
        frozen.count,
        frozen.stage,
        output,
        &frozen.predecessor_root,
        &frozen.successor_root,
        &frozen.output_digests[output as usize],
        tag,
    );
    if journal != expected {
        return Err("legacy witness disagrees with frozen stage");
    }
    Ok((
        input,
        witness[OPEN..DATA].try_into().expect("fixed opening"),
    ))
}
