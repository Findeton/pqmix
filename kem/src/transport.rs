use crate::terminal::eof;
use crate::{
    freeze_terminal, invalid, publish_new, write_terminal, Hash, Opening, Quorum, TerminalHeader,
    Verification,
};
use ml_kem::{
    kem::{Decapsulate, KeyExport},
    DecapsulationKey1024, Seed,
};
use pqmix_relation as rel;
use serde::Serialize;
use std::{
    array,
    collections::HashSet,
    fs::{self, File, OpenOptions, Permissions},
    io::{self, BufReader, BufWriter, Read, Write},
    os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::Instant,
};

fn draw<const N: usize>(rng: &mut impl Read) -> io::Result<[u8; N]> {
    let mut out = [0; N];
    rng.read_exact(&mut out)?;
    Ok(out)
}
fn below(rng: &mut impl Read, bound: u32) -> io::Result<u32> {
    let cutoff = (1u64 << 32) / u64::from(bound) * u64::from(bound);
    loop {
        let w = u32::from_le_bytes(draw(rng)?);
        if u64::from(w) < cutoff {
            return Ok(w % bound);
        }
    }
}
fn permutation(count: u32, rng: &mut impl Read) -> io::Result<Vec<u32>> {
    let mut p: Vec<_> = (0..count).collect();
    for i in (1..count).rev() {
        let j = below(rng, i + 1)?;
        p.swap(i as usize, j as usize)
    }
    Ok(p)
}
pub fn recipient_opening(
    key: &DecapsulationKey1024,
    session: &[u8; 32],
    id: &Hash,
    role: usize,
    row: &[u8],
) -> io::Result<Opening> {
    if row.len() < rel::OVERHEAD {
        return Err(invalid("short committed envelope"));
    }
    let ct = &row[..rel::KEY_BYTES];
    let ss = key
        .decapsulate_slice(ct)
        .map_err(|_| invalid("incorrect ML-KEM ciphertext width"))?;
    rel::derive_opening(session, id, role, ct, ss.as_slice()).map_err(invalid)
}
pub fn open_recipient(
    key: &DecapsulationKey1024,
    session: &[u8; 32],
    id: &Hash,
    role: usize,
    row: &[u8],
) -> io::Result<Vec<u8>> {
    let opening = recipient_opening(key, session, id, role, row)?;
    rel::open_record(session, id, role, row, &opening).map_err(invalid)
}

/// Local synthetic roles for measuring ciphertext transport. A proof-bearing
/// election separately authenticates its roster, accepted casts, and each stage.
pub struct SyntheticTransport {
    pub session: [u8; 32],
    pub public_keys: [Vec<u8>; 6],
    key_ids: [Hash; 6],
    keys: [Option<DecapsulationKey1024>; 6],
}
impl SyntheticTransport {
    pub fn new(rng: &mut impl Read) -> io::Result<Self> {
        let session = draw(rng)?;
        let mut keys = Vec::with_capacity(6);
        for _ in 0..6 {
            keys.push(Some(DecapsulationKey1024::from_seed(Seed::from(
                draw::<64>(rng)?,
            ))))
        }
        let keys: [Option<DecapsulationKey1024>; 6] = keys
            .try_into()
            .map_err(|_| invalid("incorrect committee"))?;
        let public_keys = array::from_fn(|i| {
            keys[i]
                .as_ref()
                .unwrap()
                .encapsulation_key()
                .to_bytes()
                .to_vec()
        });
        let key_ids = public_keys.each_ref().map(|pk| rel::hash(&[pk]));
        TerminalHeader::new(1, [1, 2], session, key_ids)?;
        Ok(Self {
            session,
            public_keys,
            keys,
            key_ids,
        })
    }
    pub fn header(&self, count: u32, quorum: Quorum) -> io::Result<TerminalHeader> {
        TerminalHeader::new(count, quorum, self.session, self.key_ids)
    }
    pub fn write_cast(
        &self,
        count: u32,
        output: impl Write,
        rng: &mut impl Read,
    ) -> io::Result<()> {
        if !(1..=rel::MAX_BALLOTS).contains(&count) {
            return Err(invalid("invalid cast count"));
        }
        let keys = self.public_keys.each_ref().map(Vec::as_slice);
        let mut w = BufWriter::with_capacity(128 * 1024, output);
        for i in 0..count {
            let mut label = [0; 30];
            label[0] = (i % 3 + 1) as u8;
            let mut slopes = [0; 30];
            for a in &mut slopes {
                *a = below(rng, 257)? as u16
            }
            let mut coins = [([0; 32], [0; 12]); 6];
            for c in &mut coins {
                *c = (draw(rng)?, draw(rng)?)
            }
            let (row, _sender_openings) =
                rel::form_cast(&self.session, &keys, &label, &slopes, &coins).map_err(invalid)?;
            w.write_all(&row)?;
        }
        w.flush()
    }
    /// The input file is private and created exclusively. Scan all exact-width
    /// rows before drawing the permutation; pin complete rows for the second pass.
    pub fn mix(
        &self,
        count: u32,
        stage: usize,
        mut input: &File,
        output: impl Write,
        rng: &mut impl Read,
    ) -> io::Result<()> {
        use std::io::Seek;
        if stage >= 3 || !(1..=rel::MAX_BALLOTS).contains(&count) {
            return Err(invalid("invalid mixer stage or count"));
        }
        let width = rel::board_width(stage as u8).map_err(invalid)?;
        input.rewind()?;
        let pins = preflight(input, count, width)?;
        let p = permutation(count, rng)?;
        let key = self.keys[stage]
            .as_ref()
            .ok_or_else(|| invalid("mixer key unavailable"))?;
        let mut w = BufWriter::with_capacity(128 * 1024, output);
        let mut row = vec![0; width];
        for i in p {
            input.read_exact_at(&mut row, u64::from(i) * width as u64)?;
            if rel::hash(&[&row]) != pins[i as usize] {
                return Err(invalid("stage board rejected"));
            }
            let inner = open_recipient(key, &self.session, &self.key_ids[stage], stage, &row)
                .map_err(|_| invalid("stage board rejected"))?;
            w.write_all(&inner)?;
        }
        w.flush()
    }
    fn keep_quorum(&mut self, pair: Quorum) {
        for i in 0..3 {
            if !pair.contains(&(i as u8 + 1)) {
                self.keys[3 + i] = None;
            }
        }
    }
}
fn preflight(input: impl Read, count: u32, width: usize) -> io::Result<Vec<Hash>> {
    let mut r = BufReader::with_capacity(128 * 1024, input);
    let mut seen = HashSet::with_capacity(count as usize);
    let mut pins = Vec::with_capacity(count as usize);
    let mut row = vec![0; width];
    let mut duplicate = false;
    for _ in 0..count {
        r.read_exact(&mut row)?;
        duplicate |= !seen.insert(rel::hash(&[&row[..rel::KEY_BYTES]]));
        pins.push(rel::hash(&[&row]));
    }
    eof(&mut r)?;
    if duplicate {
        return Err(invalid("duplicate KEM header in mixer input"));
    }
    Ok(pins)
}
fn write_private(path: &Path, f: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    let result = f(&mut file).and_then(|_| file.flush());
    drop(file);
    if let Err(e) = result {
        fs::remove_file(path)?;
        return Err(e);
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct DemoReport {
    #[serde(flatten)]
    pub verification: Verification,
    pub scheme: &'static str,
    pub initial_bytes_per_ballot: usize,
    pub working_board_peak_bytes: u64,
    pub cast_s: f64,
    pub mix_s: [f64; 3],
    pub opening_s: f64,
}
pub fn run_demo(
    n: u32,
    pair: Quorum,
    private_parent: Option<&Path>,
    output: Option<&Path>,
) -> io::Result<DemoReport> {
    if !(1..=rel::MAX_BALLOTS).contains(&n) || !matches!(pair, [1, 2] | [1, 3] | [2, 3]) {
        return Err(invalid("invalid count or quorum"));
    }
    if let Some(path) = output {
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let mut rng = BufReader::with_capacity(65536, File::open("/dev/urandom")?);
    let mut roles = SyntheticTransport::new(&mut rng)?;
    let header = roles.header(n, pair)?;
    let mut builder = tempfile::Builder::new();
    builder
        .prefix("pqmix-kem-")
        .permissions(Permissions::from_mode(0o700));
    let tmp = match private_parent {
        Some(p) => builder.tempdir_in(p)?,
        None => builder.tempdir()?,
    };
    let mut board = tmp.path().join("cast");
    let t = Instant::now();
    write_private(&board, |f| roles.write_cast(n, f, &mut rng))?;
    let cast_s = t.elapsed().as_secs_f64();
    roles.keep_quorum(pair);
    let mut mix_s = [0.; 3];
    for (stage, timing) in mix_s.iter_mut().enumerate() {
        let started = Instant::now();
        let next = tmp.path().join(format!("after-{}", stage + 1));
        let file = File::open(&board)?;
        write_private(&next, |out| roles.mix(n, stage, &file, out, &mut rng))?;
        if next.metadata()?.len()
            != u64::from(n) * rel::board_width(stage as u8 + 1).map_err(invalid)? as u64
        {
            return Err(invalid("wrong output board width"));
        }
        drop(file);
        fs::remove_file(&board)?;
        board = next;
        roles.keys[stage] = None;
        *timing = started.elapsed().as_secs_f64();
    }
    let t = Instant::now();
    let pin = freeze_terminal(&header, File::open(&board)?)?;
    let archive = |w: &mut dyn Write| {
        let counts = write_terminal(&header, &pin, File::open(&board)?, w, |_, trustee, part| {
            let role = trustee + 3;
            let dk = roles.keys[role]
                .as_ref()
                .ok_or_else(|| invalid("trustee absent"))?;
            recipient_opening(dk, &header.session, &header.key_ids[role], role, part)
        })?;
        if counts != array::from_fn(|i| (n + 2 - i as u32) / 3) {
            return Err(invalid("synthetic multiset mismatch"));
        }
        Ok(counts)
    };
    let counts = match output {
        Some(path) => publish_new(path, |file| archive(file))?,
        None => archive(&mut io::sink())?,
    };
    Ok(DemoReport {
        verification: Verification::new(&header, &pin, counts),
        scheme: "mlkem1024",
        initial_bytes_per_ballot: rel::CAST_WIDTH,
        working_board_peak_bytes: u64::from(n) * (2 * rel::CAST_WIDTH - rel::OVERHEAD) as u64,
        cast_s,
        mix_s,
        opening_s: t.elapsed().as_secs_f64(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify_terminal;
    use std::io::{Cursor, Seek, SeekFrom};
    #[test]
    fn rejection_sampling_and_mixer_preflight() {
        let mut stream = Cursor::new([u32::MAX.to_le_bytes(), 5u32.to_le_bytes()].concat());
        assert_eq!(below(&mut stream, 3).unwrap(), 2);
        assert_eq!(stream.position(), 8);
        let w = rel::KEY_BYTES + 2;
        let mut input = vec![0; 2 * w];
        input[w] = 1;
        assert!(preflight(&input[..], 2, w).is_ok());
        input[w] = 0;
        input[w + rel::KEY_BYTES] = 1;
        assert!(preflight(&input[..], 2, w).is_err());
        assert!(preflight(&input[..2 * w - 1], 2, w).is_err());
        input.push(0);
        assert!(preflight(&input[..], 2, w).is_err());
        let mut rand = BufReader::new(File::open("/dev/urandom").unwrap());
        let roles = SyntheticTransport::new(&mut rand).unwrap();
        let mut repeated = tempfile::tempfile().unwrap();
        repeated.write_all(&vec![0; 2 * rel::CAST_WIDTH]).unwrap();
        let mut no_coins = Cursor::new(vec![0; 8]);
        let mut out = Vec::new();
        let err = roles
            .mix(2, 0, &repeated, &mut out, &mut no_coins)
            .unwrap_err();
        assert!(err.to_string().contains("duplicate"));
        assert_eq!(no_coins.position(), 0);
        assert!(out.is_empty());
    }
    #[test]
    fn all_quorums_decap_the_same_real_board() {
        let mut rng = BufReader::new(File::open("/dev/urandom").unwrap());
        let roles = SyntheticTransport::new(&mut rng).unwrap();
        let mut board = tempfile::tempfile().unwrap();
        roles.write_cast(2, &mut board, &mut rng).unwrap();
        for stage in 0..3 {
            let mut next = tempfile::tempfile().unwrap();
            roles.mix(2, stage, &board, &mut next, &mut rng).unwrap();
            board = next;
        }
        let mut pins = HashSet::new();
        for pair in [[1, 2], [1, 3], [2, 3]] {
            let header = roles.header(2, pair).unwrap();
            board.rewind().unwrap();
            let pin = freeze_terminal(&header, &mut board).unwrap();
            assert!(pins.insert(pin));
            let mut calls = [0usize; 3];
            let mut archive = Vec::new();
            let counts = write_terminal(&header, &pin, &mut board, &mut archive, |_, i, part| {
                calls[i] += 1;
                let role = i + 3;
                recipient_opening(
                    roles.keys[role].as_ref().unwrap(),
                    &roles.session,
                    &roles.key_ids[role],
                    role,
                    part,
                )
            })
            .unwrap();
            assert_eq!(counts, [1, 1, 0]);
            assert_eq!(verify_terminal(&archive[..], &pin).unwrap().counts, counts);
            for (i, &count) in calls.iter().enumerate() {
                assert_eq!(count, if pair.contains(&(i as u8 + 1)) { 2 } else { 0 })
            }
        }
    }
    #[test]
    fn known_fisher_yates_order_is_applied_at_each_mixer() {
        // For bounds 5, 4, 3, 2 the accepted indices are 1, 0, 2, 0.
        // The first 0xffffffff word falls outside the accepted range for 5.
        let words = [u32::MAX, 1, 0, 2, 0];
        let coins: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        let expected_order = [4usize, 3, 2, 0, 1];
        let mut draws = Cursor::new(&coins);
        assert_eq!(permutation(5, &mut draws).unwrap(), [4, 3, 2, 0, 1]);
        assert_eq!(draws.position(), coins.len() as u64);

        let mut rng = BufReader::new(File::open("/dev/urandom").unwrap());
        let roles = SyntheticTransport::new(&mut rng).unwrap();
        let mut source = tempfile::tempfile().unwrap();
        roles.write_cast(5, &mut source, &mut rng).unwrap();
        for stage in 0..3 {
            let input_width = rel::board_width(stage as u8).unwrap();
            let output_width = rel::board_width(stage as u8 + 1).unwrap();
            let mut input = Vec::new();
            source.rewind().unwrap();
            source.read_to_end(&mut input).unwrap();
            let key = roles.keys[stage].as_ref().unwrap();
            let opened: Vec<_> = input
                .chunks_exact(input_width)
                .map(|row| {
                    open_recipient(key, &roles.session, &roles.key_ids[stage], stage, row).unwrap()
                })
                .collect();
            assert_eq!(opened.len(), expected_order.len());
            assert_eq!(
                opened
                    .iter()
                    .map(|row| rel::hash(&[row]))
                    .collect::<HashSet<_>>()
                    .len(),
                5
            );
            let mut draws = Cursor::new(&coins);
            let mut output = Vec::new();
            roles
                .mix(5, stage, &source, &mut output, &mut draws)
                .unwrap();
            assert_eq!(draws.position(), coins.len() as u64);
            assert_eq!(output.len(), 5 * output_width);
            for (position, &input_index) in expected_order.iter().enumerate() {
                assert_eq!(
                    &output[position * output_width..(position + 1) * output_width],
                    opened[input_index]
                );
            }
            source = tempfile::tempfile().unwrap();
            source.write_all(&output).unwrap();
        }
    }
    #[test]
    fn changed_row_between_reads_discards_private_work() {
        let mut rng = BufReader::new(File::open("/dev/urandom").unwrap());
        let roles = SyntheticTransport::new(&mut rng).unwrap();
        let mut board = tempfile::tempfile().unwrap();
        roles.write_cast(2, &mut board, &mut rng).unwrap();
        // Both input records open under the same real mixer key. Re-reading
        // another valid record would therefore pass its own AEAD and commitment.
        let mut first = vec![0; rel::CAST_WIDTH];
        let mut replacement = vec![0; rel::CAST_WIDTH];
        board.read_exact_at(&mut first, 0).unwrap();
        board
            .read_exact_at(&mut replacement, rel::CAST_WIDTH as u64)
            .unwrap();
        assert_ne!(first, replacement);
        for row in [&first, &replacement] {
            open_recipient(
                roles.keys[0].as_ref().unwrap(),
                &roles.session,
                &roles.key_ids[0],
                0,
                row,
            )
            .unwrap();
        }
        struct Change {
            file: File,
            replacement: Vec<u8>,
        }
        impl Read for Change {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                self.file.write_all_at(&self.replacement, 0)?;
                let keep_order = 1u32.to_le_bytes();
                assert_eq!(b.len(), keep_order.len());
                b.copy_from_slice(&keep_order);
                Ok(b.len())
            }
        }
        let mut change = Change {
            file: board.try_clone().unwrap(),
            replacement,
        };
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("stage");
        board.seek(SeekFrom::Start(0)).unwrap();
        let e = write_private(&dest, |out| roles.mix(2, 0, &board, out, &mut change)).unwrap_err();
        assert_eq!(e.to_string(), "stage board rejected");
        assert!(!dest.exists());
    }
}
