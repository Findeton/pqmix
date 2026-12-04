use crate::storage::Input;
use anyhow::{anyhow, ensure, Context, Result};
use ml_kem::{kem::KeyExport, DecapsulationKey1024, Seed};
use pqmix_kem::{recipient_opening, SyntheticTransport};
use pqmix_relation::{self as rel, Hash, Opening};
use pqmix_specialized::batch;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, Cursor, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

pub fn checked<T>(x: std::result::Result<T, &'static str>) -> Result<T> {
    x.map_err(|s| anyhow!(s))
}
fn fresh_file(p: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)?)
}
fn write(p: &Path, data: &[u8]) -> Result<()> {
    let mut f = fresh_file(p)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}
fn width(stage: u8) -> Result<usize> {
    checked(rel::board_width(stage))
}
fn root(session: &[u8; 32], stage: u8, hashes: &[Hash]) -> Hash {
    let count = hashes.len() as u32;
    let mut nodes = Vec::with_capacity(hashes.len().next_power_of_two());
    for (i, row) in hashes.iter().enumerate() {
        nodes.push(rel::leaf(session, stage, count, i as u32, row));
    }
    for i in hashes.len()..hashes.len().next_power_of_two() {
        nodes.push(rel::pad(session, stage, count, i as u32));
    }
    while nodes.len() > 1 {
        let half = nodes.len() / 2;
        for i in 0..half {
            nodes[i] = rel::node(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        nodes.truncate(half);
    }
    nodes[0]
}
fn reader(path: &Path) -> Result<BufReader<File>> {
    Ok(BufReader::with_capacity(256 * 1024, File::open(path)?))
}
fn eof(r: &mut impl Read) -> Result<()> {
    ensure!(r.read(&mut [0])? == 0, "trailing fixture data");
    Ok(())
}
pub fn generate(dst: &Path, n: u32) -> Result<Value> {
    ensure!((1..=rel::MAX_BALLOTS).contains(&n), "unsupported size");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dst)
        .context("new fixture directory required")?;
    let public = dst.join("public");
    let private = dst.join("private");
    for d in [&public, &private] {
        fs::DirBuilder::new().mode(0o700).create(d)?;
    }
    let mut rng = reader(Path::new("/dev/urandom"))?;
    let mut setup = [0u8; 32 + 6 * 64];
    rng.read_exact(&mut setup)?;
    let roles = SyntheticTransport::new(&mut Cursor::new(setup.as_slice()))?;
    let seed: [u8; 64] = setup[32..96].try_into()?;
    let dk = DecapsulationKey1024::from_seed(Seed::from(seed));
    setup.fill(0);
    ensure!(
        dk.encapsulation_key().to_bytes().as_slice() == roles.public_keys[0],
        "wrong synthetic stage key"
    );
    let ids = roles.public_keys.each_ref().map(|p| rel::hash(&[p]));
    let mut commits = [[0; 48]; 3];
    for (i, commitment) in commits.iter_mut().enumerate() {
        let (mut k, mut r) = ([0; 32], [0; 32]);
        rng.read_exact(&mut k)?;
        rng.read_exact(&mut r)?;
        *commitment = rel::tag_commitment(&roles.session, i as u8, &k, &r);
    }
    write(&public.join("session.bin"), &roles.session)?;
    write(&public.join("keys.bin"), &roles.public_keys.concat())?;
    write(&public.join("tag-commitments.bin"), commits.as_flattened())?;
    let b0 = public.join("board-0.bin");
    let b1 = public.join("board-1.bin");
    let mut f = fresh_file(&b0)?;
    roles.write_cast(n, &mut f, &mut rng)?;
    f.sync_all()?;
    drop(f);
    let mut f = fresh_file(&b1)?;
    roles.mix(n, 0, &File::open(&b0)?, &mut f, &mut rng)?;
    f.sync_all()?;
    drop(f);
    let (w0, w1) = (width(0)?, width(1)?);
    let count = n as usize;
    let mut outputs = Vec::with_capacity(count);
    let mut output_positions = HashMap::with_capacity(count);
    let mut successor = reader(&b1)?;
    let mut inner = vec![0; w1];
    for j in 0..count {
        successor.read_exact(&mut inner)?;
        let digest = rel::hash(&[&inner]);
        ensure!(
            output_positions.insert(digest, j).is_none(),
            "ambiguous synthetic successor digest"
        );
        outputs.push(digest);
    }
    eof(&mut successor)?;
    let mut source = reader(&b0)?;
    let mut row = vec![0; w0];
    let mut order = vec![u32::MAX; count];
    let mut predecessors = Vec::with_capacity(count);
    let mut openings = BufWriter::new(fresh_file(&private.join("openings.bin"))?);
    let mut peeled = BufWriter::new(fresh_file(&private.join("peeled-digests.bin"))?);
    for i in 0..count {
        source.read_exact(&mut row)?;
        predecessors.push(rel::hash(&[&row]));
        let opening = recipient_opening(&dk, &roles.session, &ids[0], 0, &row)?;
        let plaintext = checked(rel::open_record(&roles.session, &ids[0], 0, &row, &opening))?;
        ensure!(
            plaintext.len() == w1,
            "incorrect independent receiver payload width"
        );
        let digest = rel::hash(&[&plaintext]);
        let j = output_positions
            .remove(&digest)
            .context("unmatched genuine successor")?;
        order[j] = i as u32;
        openings.write_all(&opening)?;
        peeled.write_all(&digest)?;
    }
    eof(&mut source)?;
    openings.flush()?;
    peeled.flush()?;
    ensure!(
        output_positions.is_empty() && !order.contains(&u32::MAX),
        "incomplete verified native permutation"
    );
    write(
        &private.join("order.bin"),
        &order
            .iter()
            .flat_map(|x| x.to_be_bytes())
            .collect::<Vec<_>>(),
    )?;
    let roster = rel::roster_digest(&roles.session, &ids, &commits);
    let before = root(&roles.session, 0, &predecessors);
    let after = root(&roles.session, 1, &outputs);
    let anchor = batch::stage_anchor(&roster, 0, n, &before, &after);
    write(
        &dst.join("synthetic-pins.bin"),
        [roster, anchor].as_flattened(),
    )?;
    write(&dst.join("READY"), &n.to_be_bytes())?;
    Ok(
        json!({"phase":"genuine_native_fixture","count":n,"widths":[w0,w1],"board_bytes":(w0+w1)*count,
        "private_compact_bytes":(64+48+4)*count,"matches_after_independent_decapsulation":n,
        "source":"fresh OS randomness, synthetic public slot modulo three labels, native write_cast + mix",
        "stage":0,"roster":hex::encode(roster),"anchor":hex::encode(anchor),"predecessor_root":hex::encode(before),"successor_root":hex::encode(after),
        "cast_proofs_verified":false,"batch_proof_verified":false}),
    )
}
pub fn fixed<const N: usize>(path: &Path) -> Result<[u8; N]> {
    fs::read(path)?
        .try_into()
        .map_err(|_| anyhow!("wrong synthetic metadata size"))
}
pub struct Boards {
    pub n: usize,
    pub session: [u8; 32],
    pub ids: [Hash; 6],
    pub commits: [Hash; 3],
    pub before: Input,
    pub after: Input,
    pub roster: Hash,
    pub anchor: Hash,
}
impl Boards {
    pub fn read(dir: &Path, mapped: bool) -> Result<Self> {
        let n = u32::from_be_bytes(fixed(&dir.join("READY"))?);
        ensure!(
            (1..=rel::MAX_BALLOTS).contains(&n),
            "unsupported fixture count"
        );
        let p = dir.join("public");
        let session = fixed(&p.join("session.bin"))?;
        let raw = fs::read(p.join("keys.bin"))?;
        ensure!(raw.len() == 6 * rel::KEY_BYTES, "incomplete role roster");
        for key in raw.chunks_exact(rel::KEY_BYTES) {
            ml_kem::EncapsulationKey1024::new(key.try_into()?)
                .map_err(|_| anyhow!("noncanonical ML-KEM public key"))?;
        }
        let ids = std::array::from_fn(|i| {
            rel::hash(&[&raw[i * rel::KEY_BYTES..(i + 1) * rel::KEY_BYTES]])
        });
        let tags: [u8; 144] = fixed(&p.join("tag-commitments.bin"))?;
        let commits = std::array::from_fn(|i| tags[48 * i..48 * i + 48].try_into().unwrap());
        let pins: [u8; 96] = fixed(&dir.join("synthetic-pins.bin"))?;
        let count = n as usize;
        let load = |s: u8| -> Result<Input> {
            Input::read(&p.join(format!("board-{s}.bin")), width(s)? * count, mapped)
        };
        Ok(Self {
            n: count,
            session,
            ids,
            commits,
            before: load(0)?,
            after: load(1)?,
            roster: pins[..48].try_into()?,
            anchor: pins[48..].try_into()?,
        })
    }
    pub fn freeze(&self) -> Result<batch::FrozenStage<'_>> {
        checked(batch::FrozenStage::new(
            &self.session,
            &self.ids,
            &self.commits,
            0,
            self.n as u32,
            &self.before,
            &self.after,
            &self.roster,
            &self.anchor,
        ))
    }
}
pub fn controls(dir: &Path, n: usize) -> Result<Vec<bool>> {
    let raw = fs::read(dir.join("private/order.bin"))?;
    ensure!(raw.len() == 4 * n, "wrong private permutation size");
    let order = raw
        .chunks_exact(4)
        .map(|x| u32::from_be_bytes(x.try_into().unwrap()) as usize)
        .collect::<Vec<_>>();
    checked(batch::waksman_controls(&order))
}
pub fn openings(dir: &Path, n: usize) -> Result<Vec<Opening>> {
    let mut rows = vec![[0; 64]; n];
    let mut f = reader(&dir.join("private/openings.bin"))?;
    f.read_exact(rows.as_flattened_mut())?;
    eof(&mut f)?;
    Ok(rows)
}
