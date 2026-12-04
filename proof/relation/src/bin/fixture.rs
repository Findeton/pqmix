//! Synthetic fixtures and independent public statements for the two zkVM relations.
//! Board generation needs Unix file permissions and an OS-provided random source.
mod phased;
use hmac::{Hmac, Mac};
use ml_kem::{kem::KeyExport, DecapsulationKey1024, Seed};
use pqmix_relation as rel;
use rel::{Hash, Opening, KEY_BYTES};
use sha2::Sha384;
use std::array;
use std::collections::HashSet;
use std::env;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

/// A domain-separated, deterministic stream for a named fixture operation.
/// The file-based replay seed deliberately makes all fixture secrets recoverable.
struct Stream {
    key: [u8; 32],
    domain: &'static [u8],
    index: u32,
    counter: u32,
    block: [u8; 48],
    position: usize,
}
impl Stream {
    fn new(key: &[u8; 32], domain: &'static [u8], index: u32) -> Self {
        Self {
            key: *key,
            domain,
            index,
            counter: 0,
            block: [0; 48],
            position: 48,
        }
    }
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let mut output = [0; N];
        for b in &mut output {
            if self.position == 48 {
                let mut h = Hmac::<Sha384>::new_from_slice(&self.key).unwrap();
                h.update(b"pqmix/private-fixture/v1/");
                h.update(&(self.domain.len() as u32).to_be_bytes());
                h.update(self.domain);
                h.update(&self.index.to_be_bytes());
                h.update(&self.counter.to_be_bytes());
                self.counter += 1;
                self.block = h.finalize().into_bytes().into();
                self.position = 0;
            }
            *b = self.block[self.position];
            self.position += 1;
        }
        output
    }
    fn below(&mut self, limit: u32) -> u32 {
        let cutoff = (1u64 << 32) / u64::from(limit) * u64::from(limit);
        loop {
            let x = u32::from_be_bytes(self.take());
            if u64::from(x) < cutoff {
                return x % limit;
            }
        }
    }
}

struct Setup {
    master: [u8; 32],
    session: [u8; 32],
    key_seeds: [[u8; 64]; 6],
    keys: [Vec<u8>; 6],
    ids: [Hash; 6],
    tag_keys: [[u8; 32]; 3],
    blinds: [[u8; 32]; 3],
    tag_commits: [Hash; 3],
    roster: Hash,
}
impl Setup {
    fn new(master: [u8; 32]) -> Self {
        let session = Stream::new(&master, b"session", 0).take();
        let key_seeds = array::from_fn(|i| Stream::new(&master, b"keygen", i as u32).take());
        let keys = key_seeds.map(|seed| {
            DecapsulationKey1024::from_seed(Seed::from(seed))
                .encapsulation_key()
                .to_bytes()
                .to_vec()
        });
        let ids = array::from_fn(|i| rel::hash(&[&keys[i]]));
        let tag_keys = array::from_fn(|i| Stream::new(&master, b"tag-key", i as u32).take());
        let blinds = array::from_fn(|i| Stream::new(&master, b"tag-blind", i as u32).take());
        let tag_commits =
            array::from_fn(|i| rel::tag_commitment(&session, i as u8, &tag_keys[i], &blinds[i]));
        let roster = rel::roster_digest(&session, &ids, &tag_commits);
        Self {
            master,
            session,
            key_seeds,
            keys,
            ids,
            tag_keys,
            blinds,
            tag_commits,
            roster,
        }
    }
}

struct Ballot {
    credential: [u8; 32],
    records: [Vec<u8>; 4],
    openings: [Opening; 6],
    cast_witness: Vec<u8>,
    cast_journal: Vec<u8>,
}
impl Ballot {
    fn new(setup: &Setup, slot: u32) -> AnyResult<Self> {
        let credential = Stream::new(&setup.master, b"credential", slot).take();
        let mut random = Stream::new(&setup.master, b"ballot-private-coins", slot);
        // This public pattern makes synthetic tallies checkable. Ordered final labels
        // reveal each cast slot modulo three, even when all coins and keys are fresh.
        let mut payload = [0; 30];
        payload[0] = (slot % 3 + 1) as u8;
        let slopes = array::from_fn(|_| random.below(257) as u16);
        let coins = array::from_fn(|_| (random.take(), random.take()));
        let keys = array::from_fn(|i| setup.keys[i].as_slice());
        let (outer, openings) = rel::form_cast(&setup.session, &keys, &payload, &slopes, &coins)?;
        let mut records = [outer, Vec::new(), Vec::new(), Vec::new()];
        for s in 0..3 {
            records[s + 1] =
                rel::open_record(&setup.session, &setup.ids[s], s, &records[s], &openings[s])?;
        }
        let w = phased::cast_witness(
            &setup.session,
            &setup.keys,
            &setup.tag_commits,
            slot,
            &credential,
            &payload,
            &slopes,
            &coins,
        );
        let journal = rel::cast_journal(
            &setup.session,
            &setup.roster,
            slot,
            &credential,
            &rel::hash(&[&records[0]]),
        );
        Ok(Self {
            credential,
            records,
            openings,
            cast_witness: w,
            cast_journal: journal,
        })
    }
}

/// Store only tree digests. Rows remain outside the tree and each padding
/// position has a distinct encoding even if some real payloads coincide.
struct Tree(Vec<Vec<Hash>>);
impl Tree {
    fn new<F>(session: &[u8; 32], board: u8, n: u32, row_digest: F) -> Self
    where
        F: Fn(u32) -> Hash,
    {
        let mut current = (0..n.next_power_of_two())
            .map(|i| {
                if i < n {
                    rel::leaf(session, board, n, i, &row_digest(i))
                } else {
                    rel::pad(session, board, n, i)
                }
            })
            .collect::<Vec<_>>();
        let mut layers = Vec::new();
        while current.len() > 1 {
            let next = current
                .chunks_exact(2)
                .map(|p| rel::node(&p[0], &p[1]))
                .collect();
            layers.push(current);
            current = next;
        }
        layers.push(current);
        Self(layers)
    }
    fn root(&self) -> Hash {
        self.0.last().unwrap()[0]
    }
    fn path(&self, mut pos: usize) -> Vec<Hash> {
        let mut path = Vec::new();
        for l in &self.0[..self.0.len() - 1] {
            path.push(l[pos ^ 1]);
            pos /= 2;
        }
        path
    }
}

struct Pair {
    witness: Vec<u8>,
    journal: Vec<u8>,
}
fn make_row(
    setup: &Setup,
    n: u32,
    s: usize,
    i: u32,
    o: u32,
    ballot: &Ballot,
    pred: &Tree,
    succ: &Tree,
) -> Pair {
    phased::row_pair(
        phased::Public {
            session: &setup.session,
            ids: &setup.ids,
            commitments: &setup.tag_commits,
            roster: &setup.roster,
        },
        phased::Position {
            n,
            stage: s,
            input: i,
            output: o,
        },
        phased::RowData {
            key: &setup.tag_keys[s],
            blind: &setup.blinds[s],
            opening: &ballot.openings[s],
            record: &ballot.records[s],
            successor_digest: rel::hash(&[&ballot.records[s + 1]]),
        },
        pred,
        succ,
    )
}

fn permutation(setup: &Setup, n: u32, stage: usize) -> Vec<usize> {
    let mut perm = (0..n as usize).collect::<Vec<_>>();
    let mut random = Stream::new(&setup.master, b"permutation", stage as u32);
    for i in (1..perm.len()).rev() {
        let j = random.below(i as u32 + 1) as usize;
        perm.swap(i, j);
    }
    perm
}

fn single(setup: &Setup, kind: &str) -> AnyResult<Pair> {
    if kind == "cast" {
        let ballot = Ballot::new(setup, 0)?;
        return Ok(Pair {
            witness: ballot.cast_witness,
            journal: ballot.cast_journal,
        });
    }
    let n = 100_000;
    let o = 45_678;
    let perm = permutation(setup, n, 0);
    let i = perm[o as usize] as u32;
    let mut before = Vec::with_capacity(n as usize);
    let mut after = Vec::with_capacity(n as usize);
    let mut headers = [
        HashSet::with_capacity(n as usize),
        HashSet::with_capacity(n as usize),
    ];
    let mut selected = None;
    for j in 0..n {
        let ballot = Ballot::new(setup, j)?;
        // Enforce the same per-board non-reuse check on distinct genuine casts and peels.
        for (s, seen) in headers.iter_mut().enumerate() {
            if !seen.insert(rel::hash(&[&ballot.records[s][..KEY_BYTES]])) {
                return Err("reused KEM header on representative fixture board".into());
            }
        }
        before.push(rel::hash(&[&ballot.records[0]]));
        after.push(rel::hash(&[&ballot.records[1]]));
        if j == i {
            selected = Some(ballot);
        }
    }
    drop(headers);
    let pred = Tree::new(&setup.session, 0, n, |j| before[j as usize]);
    let succ = Tree::new(&setup.session, 1, n, |j| after[perm[j as usize]]);
    Ok(make_row(
        setup,
        n,
        0,
        i,
        o,
        &selected.ok_or("missing selected ballot")?,
        &pred,
        &succ,
    ))
}

fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}
fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(bytes)
}
fn write_pair(a: &Path, b: &Path, w: &[u8], j: &[u8]) -> AnyResult<()> {
    if rel::evaluate(w)? != j {
        return Err("fixture and evaluated journal disagree".into());
    }
    write_file(a, w)?;
    if let Err(e) = write_file(b, j) {
        let _ = fs::remove_file(a);
        return Err(e.into());
    }
    Ok(())
}

fn build_board(setup: &Setup, n: u32, work: &Path) -> AnyResult<()> {
    let public = work.join("public");
    let private = work.join("private");
    private_dir(&private)?;
    private_dir(&public)?;
    write_file(&public.join("session.bin"), &setup.session)?;
    write_file(&public.join("keys.bin"), &setup.keys.concat())?;
    write_file(
        &public.join("tag-commitments.bin"),
        &setup.tag_commits.concat(),
    )?;
    write_file(&private.join("seeds.bin"), &setup.key_seeds.concat())?;
    let ballots = (0..n)
        .map(|i| Ballot::new(setup, i))
        .collect::<AnyResult<Vec<_>>>()?;
    let mut credentials = Vec::new();
    for (i, ballot) in ballots.iter().enumerate() {
        credentials.extend(ballot.credential);
        write_pair(
            &private.join(format!("cast-{i}.witness")),
            &public.join(format!("cast-{i}.journal")),
            &ballot.cast_witness,
            &ballot.cast_journal,
        )?;
    }
    write_file(&public.join("credentials.bin"), &credentials)?;
    let mut order = (0..n as usize).collect::<Vec<_>>();
    let make_tree = |s: usize, order: &[usize]| {
        Tree::new(&setup.session, s as u8, n, |i| {
            rel::hash(&[&ballots[order[i as usize]].records[s]])
        })
    };
    let emit_list = |s: usize, order: &[usize]| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(public.join(format!("board-{s}.bin")))?;
        for &b in order {
            f.write_all(&ballots[b].records[s])?;
        }
        Ok(())
    };
    let mut tree = make_tree(0, &order);
    emit_list(0, &order)?;
    for s in 0..3 {
        let perm = permutation(setup, n, s);
        let next = perm.iter().map(|&i| order[i]).collect::<Vec<_>>();
        let successor = make_tree(s + 1, &next);
        for (o, &i) in perm.iter().enumerate() {
            let p = make_row(
                setup,
                n,
                s,
                i as u32,
                o as u32,
                &ballots[order[i]],
                &tree,
                &successor,
            );
            write_pair(
                &private.join(format!("row-{s}-{o}.witness")),
                &public.join(format!("row-{s}-{o}.journal")),
                &p.witness,
                &p.journal,
            )?;
        }
        emit_list(s + 1, &next)?;
        order = next;
        tree = successor;
    }
    for j in 0..3 {
        let mut opens = Vec::new();
        for &b in &order {
            opens.extend(ballots[b].openings[3 + j]);
        }
        write_file(&private.join(format!("open-{j}.bin")), &opens)?;
    }
    Ok(())
}

fn board(setup: &Setup, n: u32, out: &Path) -> AnyResult<()> {
    if !(1..=64).contains(&n) {
        return Err("choose between 1 and 64 votes for a full fixture".into());
    }
    // Reserve the destination and publish only fully constructed contents.
    private_dir(out)?;
    let staging = out.join("staging");
    let result = (|| -> AnyResult<()> {
        private_dir(&staging)?;
        build_board(setup, n, &staging)?;
        fs::rename(staging.join("private"), out.join("private"))?;
        fs::rename(staging.join("public"), out.join("public"))?;
        fs::remove_dir(&staging)?;
        write_file(&out.join("READY"), b"pqmix synthetic fixture v1\n")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(out);
    }
    result
}

fn main() -> AnyResult<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if args.first().is_some_and(|v| v.starts_with("protocol-")) {
        return phased::dispatch(&args);
    }
    if !(3..=4).contains(&args.len()) || !matches!(args[0].as_str(), "cast" | "row" | "board") {
        return Err("usage: pqmix-fixture {cast|row} PRIVATE_FILE EXPECTED_FILE [SEED_FILE], or pqmix-fixture board N NEW_DIR [SEED_FILE]".into());
    }
    let mut master = [0; 32];
    if let Some(path) = args.get(3) {
        master = fs::read(path)?
            .try_into()
            .map_err(|_| "fixture seed must be exactly 32 bytes")?;
    } else {
        File::open("/dev/urandom")?.read_exact(&mut master)?;
    }
    let setup = Setup::new(master);
    if args[0] == "board" {
        board(&setup, args[1].parse()?, Path::new(&args[2]))
    } else {
        let p = single(&setup, &args[0])?;
        write_pair(
            Path::new(&args[1]),
            Path::new(&args[2]),
            &p.witness,
            &p.journal,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cast_binds_slot_roster_and_credential_and_checks_every_symbol() -> AnyResult<()> {
        let setup = Setup::new([17; 32]);
        let ballot = Ballot::new(&setup, 1)?;
        let w = &ballot.cast_witness;
        let slot = 9 + 32 + 6 * KEY_BYTES + 3 * 48;
        let credential = slot + 4;
        let vote = credential + 32;
        let slope = vote + 30;
        let coins = slope + 60;
        assert_eq!(w.len(), 9983);
        assert_eq!(ballot.cast_journal.len(), 173);
        assert_eq!(rel::evaluate(w)?, ballot.cast_journal);
        for (pos, value) in [(vote, 0), (vote, 4), (vote + 29, 1), (slope + 1, 2)] {
            let mut edited = w.clone();
            edited[pos] = value;
            assert!(rel::evaluate(&edited).is_err());
        }
        let mut invalid_pk = w.clone();
        invalid_pk[41..43].fill(0xff); // first 12-bit coefficient exceeds 3328
        assert!(rel::evaluate(&invalid_pk).is_err());
        let mut invalid_slot = w.clone();
        invalid_slot[slot..slot + 4].copy_from_slice(&100_000u32.to_be_bytes());
        assert!(rel::evaluate(&invalid_slot).is_err());

        // A different context or honest randomness can describe another cast.
        // A public verifier accepts only the external, expected journal.
        for pos in [
            slot + 3,
            credential,
            slot - 1,
            coins,
            coins + 5 * 44 + 43,
            9,
        ] {
            let mut edited = w.clone();
            edited[pos] ^= 1;
            assert_ne!(rel::evaluate(&edited)?, ballot.cast_journal);
        }
        assert!(rel::evaluate(&w[..w.len() - 1]).is_err());
        let mut trailing = w.clone();
        trailing.push(0);
        assert!(rel::evaluate(&trailing).is_err());
        Ok(())
    }

    #[test]
    fn row_binds_both_boards_and_tag_ignores_output_position() -> AnyResult<()> {
        let setup = Setup::new([51; 32]);
        let ballots = (0..3)
            .map(|i| Ballot::new(&setup, i))
            .collect::<AnyResult<Vec<_>>>()?;
        let before = Tree::new(&setup.session, 0, 3, |i| {
            rel::hash(&[&ballots[i as usize].records[0]])
        });
        let order = [2, 0, 1];
        let after = Tree::new(&setup.session, 1, 3, |o| {
            rel::hash(&[&ballots[order[o as usize]].records[1]])
        });
        let row = make_row(&setup, 3, 0, 2, 0, &ballots[2], &before, &after);
        assert_eq!(row.journal.len(), 290);
        assert_eq!(rel::evaluate(&row.witness)?, row.journal);
        let count = 9 + 32 + 9 * 48;
        let stage = count + 4;
        let i = stage + 1;
        let o = i + 4;
        let tag_key = o + 4;
        let blind = tag_key + 32;
        let opening = blind + 32;
        let record = opening + 64;
        let input_path = record + rel::board_width(0)?;
        // The last byte of either of these sibling arrays can change the root.
        let output_path = input_path + 2 * 48;
        for pos in [i + 3, o + 3, input_path, output_path] {
            let mut edited = row.witness.clone();
            edited[pos] ^= 1;
            assert!(rel::evaluate(&edited).map_or(true, |j| j != row.journal));
        }
        for pos in [
            stage,
            tag_key,
            blind,
            opening,
            record,
            record + KEY_BYTES,
            record + KEY_BYTES + 48,
            input_path - 1,
        ] {
            let mut edited = row.witness.clone();
            edited[pos] ^= 1;
            assert!(rel::evaluate(&edited).is_err());
        }
        for (offset, value) in [(count, 0), (count, 100_001), (i, 3), (o, 3)] {
            let mut edited = row.witness.clone();
            edited[offset..offset + 4].copy_from_slice(&u32::to_be_bytes(value));
            assert!(rel::evaluate(&edited).is_err());
        }
        // Moving that input to a different output in a *different* candidate board
        // must produce the same tag. Recomputing the expected successor root is mandatory.
        let other = Tree::new(&setup.session, 1, 3, |o| {
            rel::hash(&[&ballots[o as usize].records[1]])
        });
        let moved = make_row(&setup, 3, 0, 2, 2, &ballots[2], &before, &other);
        let moved_journal = rel::evaluate(&moved.witness)?;
        assert_eq!(&moved_journal[242..], &row.journal[242..]);
        assert_ne!(moved_journal, row.journal);
        Ok(())
    }

    #[test]
    fn sharing_and_authenticated_opening_work_for_each_trustee_pair() -> AnyResult<()> {
        let setup = Setup::new([27; 32]);
        let inv = |v: u16| (1u32..257).find(|&i| i * u32::from(v) % 257 == 1).unwrap();
        for slot in 0..3 {
            let ballot = Ballot::new(&setup, slot)?;
            let final_board = &ballot.records[3];
            let mut shares = [[0u16; 30]; 3];
            for (t, record) in final_board.chunks_exact(rel::OVERHEAD + 60).enumerate() {
                let p = rel::open_record(
                    &setup.session,
                    &setup.ids[3 + t],
                    3 + t,
                    record,
                    &ballot.openings[3 + t],
                )?;
                for (out, encoded) in shares[t].iter_mut().zip(p.chunks_exact(2)) {
                    *out = u16::from_le_bytes(encoded.try_into().unwrap());
                }
            }
            for (a, b) in [(0, 1), (0, 2), (1, 2)] {
                let (x, y) = (a as u32 + 1, b as u32 + 1);
                for k in 0..30 {
                    let numerator =
                        (y * u32::from(shares[a][k]) + 257 * 4 - x * u32::from(shares[b][k])) % 257;
                    let recovered = numerator * inv((y - x) as u16) % 257;
                    assert_eq!(recovered, if k == 0 { slot + 1 } else { 0 });
                }
            }
        }
        Ok(())
    }

    #[test]
    fn canonical_padding_depth_and_singleton() -> AnyResult<()> {
        let ses = [12; 32];
        let rd = rel::hash(&[b"one"]);
        let one = rel::leaf(&ses, 0, 1, 0, &rd);
        assert_eq!(one, rel::path_root(&ses, 0, 1, 0, &rd, &[])?);
        assert!(rel::path_root(&ses, 0, 1, 0, &rd, &[one]).is_err());
        assert!(rel::path_root(&ses, 0, 3, 3, &rd, &[one, one]).is_err());
        assert_ne!(rel::pad(&ses, 0, 3, 3), rel::leaf(&ses, 0, 3, 3, &rd));
        assert_ne!(rel::pad(&ses, 1, 3, 3), rel::pad(&ses, 0, 3, 3));
        assert_ne!(rel::node(&rd, &one), rel::node(&one, &rd));
        Ok(())
    }

    #[test]
    fn outer_encapsulation_matches_nist_acvp_1024_case_51() -> AnyResult<()> {
        // NIST ACVP ML-KEM-encapDecap-FIPS203, group 3 / test 51.
        let data = include_bytes!("../../tests/data/nist-mlkem1024-tc51.kat");
        let (public_key, tail) = data.split_at(KEY_BYTES);
        let (m, tail) = tail.split_at(32);
        let (expected_ss, expected_ct) = tail.split_at(32);
        let setup = Setup::new([89; 32]);
        let mut keys = std::array::from_fn(|i| setup.keys[i].as_slice());
        keys[0] = public_key;
        let mut stream = Stream::new(&setup.master, b"vector-auxiliary", 0);
        let mut coins = std::array::from_fn(|_| (stream.take(), stream.take()));
        coins[0].0 = m.try_into()?;
        let mut payload = [0; 30];
        payload[0] = 3;
        let slopes = std::array::from_fn(|_| stream.below(257) as u16);
        let (outer, openings) = rel::form_cast(&setup.session, &keys, &payload, &slopes, &coins)?;
        assert_eq!(&outer[..KEY_BYTES], expected_ct);

        let mut context = b"pqmix/committed-envelope/v1/context".to_vec();
        let id = rel::hash(&[public_key]);
        for field in [
            setup.session.as_slice(),
            b"pqmix-research-envelope-v1/mlkem1024/mixer/0".as_slice(),
            &id,
            expected_ct,
        ] {
            context.extend((field.len() as u32).to_be_bytes());
            context.extend(field);
        }
        let mut info = b"pqmix/committed-envelope/v1/derive/".to_vec();
        info.extend(rel::hash(&[&context]));
        let mut expected_opening = [0; 64];
        hkdf::Hkdf::<Sha384>::new(Some(&setup.session), expected_ss)
            .expand(&info, &mut expected_opening)
            .unwrap();
        assert_eq!(openings[0], expected_opening);
        Ok(())
    }
}
