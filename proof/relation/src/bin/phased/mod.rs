//! Native role operations for already-authorized synthetic protocol phases.
//! The election controller authenticates the roster, slots and predecessor before invoking a role.
use super::{private_dir, write_file, write_pair, AnyResult, Pair, Tree};
use ml_kem::{
    kem::{Decapsulate, KeyExport},
    ml_kem_1024, DecapsulationKey1024, EncapsulationKey1024, Seed,
};
use pqmix_relation::{self as rel, Coins, Hash, Opening, KEY_BYTES, MAX_BALLOTS};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

struct Fresh(BufReader<File>);
impl Fresh {
    fn new() -> io::Result<Self> {
        Ok(Self(BufReader::new(File::open("/dev/urandom")?)))
    }
    fn bytes<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut b = [0; N];
        self.0.read_exact(&mut b)?;
        Ok(b)
    }
    fn below(&mut self, n: u32) -> io::Result<u32> {
        let limit = (1u64 << 32) / u64::from(n) * u64::from(n);
        loop {
            let x = u32::from_be_bytes(self.bytes()?);
            if u64::from(x) < limit {
                return Ok(x % n);
            }
        }
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
fn destination(path: &Path) -> AnyResult<PathBuf> {
    let name = path.file_name().ok_or("expected a new named destination")?;
    Ok(fs::canonicalize(parent(path))?.join(name))
}
struct Scratch(PathBuf);
impl Scratch {
    fn new(parent: &Path) -> AnyResult<Self> {
        let mut rng = Fresh::new()?;
        loop {
            let path = parent.join(format!(
                ".pqmix-stage-{:032x}",
                u128::from_be_bytes(rng.bytes()?)
            ));
            match private_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Reserve a fresh destination, build privately beside it, then atomically replace the
/// empty reservation. A failed grouped registration removes only its own reserved paths.
struct Output {
    target: PathBuf,
    staging: Scratch,
    installed: bool,
    keep: bool,
}
impl Output {
    fn new(path: &Path) -> AnyResult<Self> {
        let target = destination(path)?;
        let staging = Scratch::new(parent(&target))?;
        private_dir(&target)?;
        Ok(Self {
            target,
            staging,
            installed: false,
            keep: false,
        })
    }
    fn install(&mut self) -> AnyResult<()> {
        fs::rename(&self.staging.0, &self.target)?;
        self.installed = true;
        Ok(())
    }
    fn finish(mut self) -> AnyResult<()> {
        self.install()?;
        self.keep = true;
        Ok(())
    }
}
impl Drop for Output {
    fn drop(&mut self) {
        if !self.keep {
            if self.installed {
                let _ = fs::remove_dir_all(&self.target);
            } else {
                let _ = fs::remove_dir(&self.target);
            }
        }
    }
}

fn create(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}
fn fixed<const N: usize>(path: &Path) -> AnyResult<[u8; N]> {
    let mut f = File::open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.len() != N as u64 {
        return Err("wrong fixed field size".into());
    }
    let mut buf = [0; N];
    f.read_exact(&mut buf)?;
    Ok(buf)
}
fn checked_file(path: &Path, bytes: u64) -> AnyResult<File> {
    let f = File::open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.len() != bytes {
        return Err(format!("wrong file type or size for {}", path.display()).into());
    }
    Ok(f)
}
fn read_record(f: &File, index: u32, buf: &mut [u8]) -> io::Result<()> {
    f.read_exact_at(buf, u64::from(index) * buf.len() as u64)
}
fn valid_count(n: u32) -> AnyResult<()> {
    if n == 0 || n > MAX_BALLOTS {
        return Err("ballot count must be 1 through 100000".into());
    }
    Ok(())
}

pub(super) struct Public<'a> {
    pub session: &'a [u8; 32],
    pub ids: &'a [Hash; 6],
    pub commitments: &'a [Hash; 3],
    pub roster: &'a Hash,
}
pub(super) struct Position {
    pub n: u32,
    pub stage: usize,
    pub input: u32,
    pub output: u32,
}
pub(super) struct RowData<'a> {
    pub key: &'a [u8; 32],
    pub blind: &'a [u8; 32],
    pub opening: &'a Opening,
    pub record: &'a [u8],
    pub successor_digest: Hash,
}

pub(super) fn cast_witness(
    session: &[u8; 32],
    keys: &[Vec<u8>; 6],
    commitments: &[Hash; 3],
    slot: u32,
    credential: &[u8; 32],
    payload: &[u8; 30],
    slopes: &[u16; 30],
    coins: &[Coins; 6],
) -> Vec<u8> {
    let mut w = Vec::from(rel::WITNESS_HEADER.as_slice());
    w.push(b'C');
    w.extend(session);
    for key in keys {
        w.extend(key);
    }
    for commit in commitments {
        w.extend(commit);
    }
    w.extend(slot.to_be_bytes());
    w.extend(credential);
    w.extend(payload);
    for slope in slopes {
        w.extend(slope.to_le_bytes());
    }
    for (m, nonce) in coins {
        w.extend(m);
        w.extend(nonce);
    }
    w
}

pub(super) fn row_pair(
    public: Public<'_>,
    p: Position,
    data: RowData<'_>,
    before: &Tree,
    after: &Tree,
) -> Pair {
    let s = p.stage as u8;
    let mut w = Vec::from(rel::WITNESS_HEADER.as_slice());
    w.push(b'R');
    w.extend(public.session);
    for id in public.ids {
        w.extend(id);
    }
    for c in public.commitments {
        w.extend(c);
    }
    w.extend(p.n.to_be_bytes());
    w.push(s);
    w.extend(p.input.to_be_bytes());
    w.extend(p.output.to_be_bytes());
    w.extend(data.key);
    w.extend(data.blind);
    w.extend(data.opening);
    w.extend(data.record);
    for h in before
        .path(p.input as usize)
        .into_iter()
        .chain(after.path(p.output as usize))
    {
        w.extend(h);
    }
    let root = before.root();
    let tag = rel::tag(public.session, public.roster, s, &root, p.input, data.key);
    let journal = rel::row_journal(
        public.session,
        public.roster,
        p.n,
        s,
        p.output,
        &root,
        &after.root(),
        &data.successor_digest,
        &tag,
    );
    Pair {
        witness: w,
        journal,
    }
}

struct Registration {
    session: [u8; 32],
    keys: [Vec<u8>; 6],
    ids: [Hash; 6],
    commits: [Hash; 3],
    roster: Hash,
    credentials: Vec<[u8; 32]>,
}
impl Registration {
    fn read(dir: &Path) -> AnyResult<Self> {
        let session = fixed(&dir.join("session.bin"))?;
        let mut f = checked_file(&dir.join("keys.bin"), (6 * KEY_BYTES) as u64)?;
        let mut keys: [Vec<u8>; 6] = std::array::from_fn(|_| vec![0; KEY_BYTES]);
        for k in &mut keys {
            f.read_exact(k)?;
            EncapsulationKey1024::new(k.as_slice().try_into()?)
                .map_err(|_| "bad registered ML-KEM key")?;
        }
        let ids = std::array::from_fn(|i| rel::hash(&[&keys[i]]));
        if ids.iter().collect::<HashSet<_>>().len() != 6 {
            return Err("duplicate registered public key".into());
        }
        let mut f = checked_file(&dir.join("tag-commitments.bin"), 144)?;
        let mut commits = [[0; 48]; 3];
        for c in &mut commits {
            f.read_exact(c)?;
        }
        let roster = rel::roster_digest(&session, &ids, &commits);
        let mut f = File::open(dir.join("credentials.bin"))?;
        let m = f.metadata()?;
        let n = m.len() / 32;
        if !m.is_file() || m.len() % 32 != 0 || n == 0 || n > u64::from(MAX_BALLOTS) {
            return Err("invalid credential list size".into());
        }
        let mut credentials = vec![[0; 32]; n as usize];
        let mut seen = HashSet::with_capacity(n as usize);
        for c in &mut credentials {
            f.read_exact(c)?;
            if !seen.insert(*c) {
                return Err("duplicate credential".into());
            }
        }
        Ok(Self {
            session,
            keys,
            ids,
            commits,
            roster,
            credentials,
        })
    }
    fn public(&self) -> Public<'_> {
        Public {
            session: &self.session,
            ids: &self.ids,
            commitments: &self.commits,
            roster: &self.roster,
        }
    }
    fn count(&self) -> u32 {
        self.credentials.len() as u32
    }
    fn key(&self, role: usize, dir: &Path) -> AnyResult<DecapsulationKey1024> {
        let dk = DecapsulationKey1024::from_seed(Seed::from(fixed::<64>(&dir.join("seed.bin"))?));
        if dk.encapsulation_key().to_bytes().as_slice() != self.keys[role] {
            return Err("role key does not match registered recipient".into());
        }
        Ok(dk)
    }
    fn opening(&self, dk: &DecapsulationKey1024, role: usize, record: &[u8]) -> AnyResult<Opening> {
        let ct = record.get(..KEY_BYTES).ok_or("truncated ML-KEM header")?;
        let ct_ref: &ml_kem_1024::Ciphertext = ct.try_into()?;
        let ss = dk.decapsulate(ct_ref);
        Ok(rel::derive_opening(
            &self.session,
            &self.ids[role],
            role,
            ct,
            ss.as_slice(),
        )?)
    }
}

fn prepare(n: u32, private_path: &Path, public_path: &Path) -> AnyResult<()> {
    valid_count(n)?;
    let a = destination(private_path)?;
    let b = destination(public_path)?;
    if a.starts_with(&b) || b.starts_with(&a) {
        return Err("registration and role directories must be separate".into());
    }
    let mut private = Output::new(&a)?;
    let mut public = Output::new(&b)?;
    let mut rng = Fresh::new()?;
    let session = rng.bytes::<32>()?;
    write_file(&public.staging.0.join("session.bin"), &session)?;
    let mut pks = Vec::with_capacity(6 * KEY_BYTES);
    let mut commits = Vec::with_capacity(144);
    for role in 0..6 {
        let (kind, index) = if role < 3 {
            ("mixer", role)
        } else {
            ("trustee", role - 3)
        };
        let dir = private.staging.0.join(format!("{kind}-{index}"));
        private_dir(&dir)?;
        let seed = rng.bytes::<64>()?;
        let key = DecapsulationKey1024::from_seed(Seed::from(seed));
        pks.extend(key.encapsulation_key().to_bytes().as_slice());
        write_file(&dir.join("seed.bin"), &seed)?;
        if role < 3 {
            let k = rng.bytes::<32>()?;
            let blind = rng.bytes::<32>()?;
            write_file(&dir.join("tag-key.bin"), &k)?;
            write_file(&dir.join("blind.bin"), &blind)?;
            commits.extend(rel::tag_commitment(&session, role as u8, &k, &blind));
        }
    }
    write_file(&public.staging.0.join("keys.bin"), &pks)?;
    write_file(&public.staging.0.join("tag-commitments.bin"), &commits)?;
    let mut creds = BufWriter::new(create(&public.staging.0.join("credentials.bin"))?);
    let mut seen = HashSet::with_capacity(n as usize);
    while seen.len() < n as usize {
        let c = rng.bytes::<32>()?;
        if seen.insert(c) {
            creds.write_all(&c)?;
        }
    }
    creds.flush()?;
    drop(creds);
    Registration::read(&public.staging.0)?;
    private.install()?;
    public.install()?;
    private.keep = true;
    public.keep = true;
    Ok(())
}

fn stage_dirs(out: &Output) -> AnyResult<(PathBuf, PathBuf)> {
    let secret = out.staging.0.join("private");
    let public = out.staging.0.join("public");
    private_dir(&secret)?;
    private_dir(&public)?;
    Ok((secret, public))
}
fn finish_stage(out: Output) -> AnyResult<()> {
    write_file(
        &out.staging.0.join("READY"),
        b"pqmix synthetic protocol stage v1\n",
    )?;
    out.finish()
}

fn cast(dir: &Path, dest: &Path, choices: Option<&Path>) -> AnyResult<()> {
    let r = Registration::read(dir)?;
    let mut chosen = choices
        .map(|p| checked_file(p, u64::from(r.count())).map(BufReader::new))
        .transpose()?;
    let out = Output::new(dest)?;
    let (secret, public) = stage_dirs(&out)?;
    let mut rows = BufWriter::new(create(&public.join("board-0.bin"))?);
    let mut random = Fresh::new()?;
    let keys = std::array::from_fn(|i| r.keys[i].as_slice());
    let mut seen = HashSet::with_capacity(r.count() as usize);
    for (slot, credential) in r.credentials.iter().enumerate() {
        let mut payload = [0; 30];
        if let Some(f) = chosen.as_mut() {
            f.read_exact(&mut payload[..1])?;
        } else {
            payload[0] = 1 + random.below(3)? as u8;
        }
        let mut slopes = [0u16; 30];
        for a in &mut slopes {
            *a = random.below(257)? as u16;
        }
        let mut coins = [([0; 32], [0; 12]); 6];
        for c in &mut coins {
            *c = (random.bytes()?, random.bytes()?);
        }
        let (outer, _) = rel::form_cast(&r.session, &keys, &payload, &slopes, &coins)?;
        if !seen.insert(rel::hash(&[&outer[..KEY_BYTES]])) {
            return Err("duplicate cast KEM header".into());
        }
        let journal = rel::cast_journal(
            &r.session,
            &r.roster,
            slot as u32,
            credential,
            &rel::hash(&[&outer]),
        );
        let w = cast_witness(
            &r.session,
            &r.keys,
            &r.commits,
            slot as u32,
            credential,
            &payload,
            &slopes,
            &coins,
        );
        write_pair(
            &secret.join(format!("cast-{slot}.witness")),
            &public.join(format!("cast-{slot}.journal")),
            &w,
            &journal,
        )?;
        rows.write_all(&outer)?;
    }
    rows.flush()?;
    drop(rows);
    finish_stage(out)
}

fn predecessor_digests(file: &File, n: u32, width: usize) -> AnyResult<Vec<Hash>> {
    let mut hashes = Vec::with_capacity(n as usize);
    let mut seen = HashSet::with_capacity(n as usize);
    let mut row = vec![0; width];
    for i in 0..n {
        read_record(file, i, &mut row)?;
        if !seen.insert(rel::hash(&[&row[..KEY_BYTES]])) {
            return Err("duplicate predecessor KEM header".into());
        }
        hashes.push(rel::hash(&[&row]));
    }
    Ok(hashes)
}

fn mix(stage: usize, secret_dir: &Path, dir: &Path, dest: &Path) -> AnyResult<()> {
    if stage >= 3 {
        return Err("stage must be 0, 1 or 2".into());
    }
    let r = Registration::read(dir)?;
    let n = r.count();
    let key = r.key(stage, secret_dir)?;
    let tag_key = fixed(&secret_dir.join("tag-key.bin"))?;
    let blind = fixed(&secret_dir.join("blind.bin"))?;
    if rel::tag_commitment(&r.session, stage as u8, &tag_key, &blind) != r.commits[stage] {
        return Err("tag-key commitment mismatch".into());
    }
    let width = rel::board_width(stage as u8)?;
    let input = checked_file(
        &dir.join(format!("board-{stage}.bin")),
        u64::from(n) * width as u64,
    )?;
    let in_digests = predecessor_digests(&input, n, width)?;
    let pred = Tree::new(&r.session, stage as u8, n, |j| in_digests[j as usize]);
    let mut rng = Fresh::new()?;
    let mut perm = (0..n).collect::<Vec<_>>();
    for j in (1..perm.len()).rev() {
        let k = rng.below(j as u32 + 1)? as usize;
        perm.swap(j, k);
    }
    let out = Output::new(dest)?;
    let (private, public) = stage_dirs(&out)?;
    let mut next = BufWriter::new(create(&public.join(format!("board-{}.bin", stage + 1)))?);
    let mut opened = Vec::with_capacity(n as usize);
    let mut output_hashes = Vec::with_capacity(n as usize);
    let mut row = vec![0; width];
    for &i in &perm {
        read_record(&input, i, &mut row)?;
        if rel::hash(&[&row]) != in_digests[i as usize] {
            return Err("predecessor changed during mixing".into());
        }
        let opening = r.opening(&key, stage, &row)?;
        let plain = rel::open_record(&r.session, &r.ids[stage], stage, &row, &opening)?;
        next.write_all(&plain)?;
        output_hashes.push(rel::hash(&[&plain]));
        opened.push(opening);
    }
    next.flush()?;
    drop(next);
    let succ = Tree::new(&r.session, stage as u8 + 1, n, |o| {
        output_hashes[o as usize]
    });
    for (o, &i) in perm.iter().enumerate() {
        read_record(&input, i, &mut row)?;
        let pair = row_pair(
            r.public(),
            Position {
                n,
                stage,
                input: i,
                output: o as u32,
            },
            RowData {
                key: &tag_key,
                blind: &blind,
                opening: &opened[o],
                record: &row,
                successor_digest: output_hashes[o],
            },
            &pred,
            &succ,
        );
        write_pair(
            &private.join(format!("row-{stage}-{o}.witness")),
            &public.join(format!("row-{stage}-{o}.journal")),
            &pair.witness,
            &pair.journal,
        )?;
    }
    finish_stage(out)
}

fn release(trustee: usize, secret: &Path, dir: &Path, dest: &Path) -> AnyResult<()> {
    if trustee >= 3 {
        return Err("trustee must be 0, 1 or 2".into());
    }
    let r = Registration::read(dir)?;
    let role = 3 + trustee;
    let key = r.key(role, secret)?;
    let width = rel::board_width(3)?;
    let mut input = BufReader::new(checked_file(
        &dir.join("board-3.bin"),
        u64::from(r.count()) * width as u64,
    )?);
    let target = destination(dest)?;
    let work = Scratch::new(parent(&target))?;
    let temp = work.0.join("openings");
    let mut output = BufWriter::new(create(&temp)?);
    let mut row = vec![0; width];
    let share_width = rel::OVERHEAD + 60;
    for _ in 0..r.count() {
        input.read_exact(&mut row)?;
        let envelope = &row[trustee * share_width..(trustee + 1) * share_width];
        let opening = r.opening(&key, role, envelope)?;
        let share = rel::open_record(&r.session, &r.ids[role], role, envelope, &opening)?;
        if share.len() != 60
            || share
                .chunks_exact(2)
                .any(|b| u16::from_le_bytes([b[0], b[1]]) > 256)
        {
            return Err("noncanonical terminal share".into());
        }
        output.write_all(&opening)?;
    }
    output.flush()?;
    drop(output);
    fs::hard_link(&temp, &target)?;
    Ok(())
}

pub(super) fn dispatch(a: &[String]) -> AnyResult<()> {
    match a.iter().map(String::as_str).collect::<Vec<_>>().as_slice(){
        ["protocol-prepare",n,secret,public]=>prepare(n.parse()?,Path::new(secret),Path::new(public)),
        ["protocol-cast",reg,out]=>cast(Path::new(reg),Path::new(out),None),
        ["protocol-cast",reg,out,choices]=>cast(Path::new(reg),Path::new(out),Some(Path::new(choices))),
        ["protocol-mix",stage,secret,public,out]=>mix(stage.parse()?,Path::new(secret),Path::new(public),Path::new(out)),
        ["protocol-release",t,secret,public,out]=>release(t.parse()?,Path::new(secret),Path::new(public),Path::new(out)),
        _=>Err("usage: protocol-prepare N NEW_PRIVATE NEW_REGISTRATION | protocol-cast REGISTRATION NEW_STAGE [PRIVATE_CHOICES] | protocol-mix S ROLE_DIR SNAPSHOT NEW_STAGE | protocol-release T ROLE_DIR SNAPSHOT NEW_OPENINGS".into())
    }
}
