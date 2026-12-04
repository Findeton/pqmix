use anyhow::{anyhow, ensure, Context, Result};
use pqmix_batch_io::validate_mlkem1024_public_key;
use pqmix_relation::{self as relation, Hash, KEY_BYTES, MAX_BALLOTS};
use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

pub(crate) const HASH_SIZE: usize = 48;

pub(crate) fn regular(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    // A named pipe in untrusted input must not block a verifier at open.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "expected a regular file: {}",
        path.display()
    );
    Ok(file)
}

pub(crate) fn exact_file(path: &Path, size: u64) -> Result<BufReader<File>> {
    let file = regular(path)?;
    ensure!(
        file.metadata()?.len() == size,
        "wrong byte length for {}",
        path.display()
    );
    Ok(BufReader::new(file))
}

pub(crate) fn eof(stream: &mut impl Read) -> Result<()> {
    ensure!(stream.read(&mut [0])? == 0, "trailing input bytes");
    Ok(())
}

fn bytes(path: &Path, size: usize) -> Result<Vec<u8>> {
    let mut stream = exact_file(path, size as u64)?;
    let mut value = vec![0; size];
    stream.read_exact(&mut value)?;
    eof(&mut stream)?;
    Ok(value)
}

pub(crate) fn fixed<const N: usize>(path: &Path) -> Result<[u8; N]> {
    let mut stream = exact_file(path, N as u64)?;
    let mut value = [0; N];
    stream.read_exact(&mut value)?;
    eof(&mut stream)?;
    Ok(value)
}

pub(crate) fn width(number: u8) -> Result<usize> {
    relation::board_width(number).map_err(|msg| anyhow!(msg))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Casts,
    Stage(u8),
    Chain,
    Board(u8),
}

impl Phase {
    pub(crate) fn label(self) -> String {
        match self {
            Self::Casts => "casts".into(),
            Self::Stage(s) => format!("stage{s}"),
            Self::Chain => "chain".into(),
            Self::Board(b) => format!("root{b}"),
        }
    }
}

impl std::str::FromStr for Phase {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        match text {
            "casts" => Ok(Self::Casts),
            "chain" => Ok(Self::Chain),
            "0" | "1" | "2" => Ok(Self::Stage(text.as_bytes()[0] - b'0')),
            "board0" | "board1" | "board2" | "board3" => Ok(Self::Board(text.as_bytes()[5] - b'0')),
            _ => Err("phase must be casts, 0, 1, 2, chain or board0 through board3".into()),
        }
    }
}

pub(crate) struct Roster {
    pub(crate) session: [u8; 32],
    pub(crate) ids: [Hash; 6],
    pub(crate) digest: Hash,
}

impl Roster {
    fn read(public: &Path) -> Result<Self> {
        let session = fixed(&public.join("session.bin"))?;
        let raw = bytes(&public.join("keys.bin"), 6 * KEY_BYTES)?;
        let mut ids = [[0; HASH_SIZE]; 6];
        let mut seen = HashSet::new();
        for (i, key) in raw.chunks_exact(KEY_BYTES).enumerate() {
            validate_mlkem1024_public_key(key)?;
            ids[i] = relation::hash(&[key]);
            ensure!(
                seen.insert(ids[i]),
                "recipient key identifiers must be distinct"
            );
        }
        let raw_commitments = bytes(&public.join("tag-commitments.bin"), 3 * HASH_SIZE)?;
        let mut commitments = [[0; HASH_SIZE]; 3];
        for (out, data) in commitments
            .iter_mut()
            .zip(raw_commitments.chunks_exact(HASH_SIZE))
        {
            out.copy_from_slice(data);
        }
        Ok(Self {
            session,
            ids,
            digest: relation::roster_digest(&session, &ids, &commitments),
        })
    }
}

pub(crate) struct Board {
    pub(crate) root: Hash,
    pub(crate) hashes: Vec<Hash>,
}

fn read_board(public: &Path, session: &[u8; 32], count: u32, number: u8) -> Result<Board> {
    let width = width(number)?;
    let mut stream = exact_file(
        &public.join(format!("board-{number}.bin")),
        u64::from(count) * width as u64,
    )?;
    let mut row = vec![0; width];
    let mut hashes = Vec::with_capacity(count as usize);
    let capacity = count.next_power_of_two();
    let mut nodes = Vec::with_capacity(capacity as usize);
    let mut headers = HashSet::with_capacity(if number < 3 { count as usize } else { 0 });
    for slot in 0..count {
        stream.read_exact(&mut row)?;
        if number < 3 {
            ensure!(
                headers.insert(relation::hash(&[&row[..KEY_BYTES]])),
                "duplicate KEM header on board {number}"
            );
        }
        let digest = relation::hash(&[&row]);
        hashes.push(digest);
        nodes.push(relation::leaf(session, number, count, slot, &digest));
    }
    eof(&mut stream)?;
    for slot in count..capacity {
        nodes.push(relation::pad(session, number, count, slot));
    }
    while nodes.len() > 1 {
        let parents = nodes.len() / 2;
        for i in 0..parents {
            nodes[i] = relation::node(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        nodes.truncate(parents);
    }
    Ok(Board {
        root: nodes[0],
        hashes,
    })
}

// A snapshot contains unverified expected statements and candidate pins. It does
// not indicate that any cryptographic receipt or external authority was checked.
pub(crate) struct Snapshot {
    pub(crate) public: PathBuf,
    pub(crate) count: u32,
    pub(crate) roster: Roster,
    pub(crate) boards: BTreeMap<u8, Board>,
    pub(crate) pins: BTreeMap<String, Hash>,
    credentials: Vec<[u8; 32]>,
}

impl Snapshot {
    pub(crate) fn read(
        public: &Path,
        count: u32,
        phase: Phase,
        registered: Option<&Hash>,
    ) -> Result<Self> {
        ensure!(
            (1..=MAX_BALLOTS).contains(&count),
            "invalid published row count"
        );
        let roster = Roster::read(public)?;
        if let Some(expected) = registered {
            ensure!(
                roster.digest == *expected,
                "roster differs from independently registered digest"
            );
        }
        let mut pins = BTreeMap::from([("roster".into(), roster.digest)]);
        let mut credentials = Vec::new();
        let mut credential_hash = None;
        if matches!(phase, Phase::Chain | Phase::Casts) {
            let ids = bytes(&public.join("credentials.bin"), count as usize * 32)?;
            let mut seen = HashSet::with_capacity(count as usize);
            for chunk in ids.chunks_exact(32) {
                let id: [u8; 32] = chunk.try_into()?;
                ensure!(seen.insert(id), "duplicate voter credential");
                credentials.push(id);
            }
            credential_hash = Some(relation::hash(&[
                b"pqmix/board/v1/credentials",
                &roster.session,
                &count.to_be_bytes(),
                &ids,
            ]));
        }
        let (first, last) = match phase {
            Phase::Casts => (0, 0),
            Phase::Chain => (0, 3),
            Phase::Stage(s) if s < 3 => (s, s + 1),
            Phase::Board(b) if b < 4 => (b, b),
            _ => anyhow::bail!("invalid stage or board"),
        };
        let mut boards = BTreeMap::new();
        for b in first..=last {
            boards.insert(b, read_board(public, &roster.session, count, b)?);
        }
        if let Phase::Board(b) = phase {
            pins.insert(format!("root{b}"), boards[&b].root);
        }
        if let Some(creds) = credential_hash {
            pins.insert(
                "casts".into(),
                relation::hash(&[
                    b"pqmix/board/v1/casts",
                    &roster.digest,
                    &count.to_be_bytes(),
                    &creds,
                    &boards[&0].root,
                ]),
            );
            if phase == Phase::Chain {
                pins.insert(
                    "chain".into(),
                    relation::hash(&[
                        b"pqmix/board/v1/chain",
                        &roster.digest,
                        &count.to_be_bytes(),
                        &creds,
                        &boards[&0].root,
                        &boards[&1].root,
                        &boards[&2].root,
                        &boards[&3].root,
                    ]),
                );
            }
        }
        for s in first..last {
            pins.insert(
                format!("stage{s}"),
                relation::hash(&[
                    b"pqmix/board/v1/stage",
                    &roster.digest,
                    &count.to_be_bytes(),
                    &[s],
                    &boards[&s].root,
                    &boards[&(s + 1)].root,
                ]),
            );
        }
        Ok(Self {
            public: public.to_path_buf(),
            count,
            roster,
            boards,
            pins,
            credentials,
        })
    }

    pub(crate) fn bind_profile(&mut self, profile: pqmix_board::CastProfile) {
        for (name, anchor) in &mut self.pins {
            if name == "casts" || name == "chain" || name.starts_with("stage") {
                *anchor = profile.phase_pin(name, anchor);
            }
        }
    }

    pub(crate) fn require_pin(&self, phase: Phase, expected: &Hash) -> Result<()> {
        ensure!(
            self.pins.get(&phase.label()) == Some(expected),
            "frozen evidence differs from independently authenticated anchor"
        );
        Ok(())
    }

    pub(crate) fn cast_statement(&self, slot: u32) -> Vec<u8> {
        relation::cast_journal(
            &self.roster.session,
            &self.roster.digest,
            slot,
            &self.credentials[slot as usize],
            &self.boards[&0].hashes[slot as usize],
        )
    }

    pub(crate) fn row_statement(&self, s: u8, slot: u32, tag: &Hash) -> Vec<u8> {
        relation::row_journal(
            &self.roster.session,
            &self.roster.digest,
            self.count,
            s,
            slot,
            &self.boards[&s].root,
            &self.boards[&(s + 1)].root,
            &self.boards[&(s + 1)].hashes[slot as usize],
            tag,
        )
    }

    // Caller must authenticate every yielded byte string using the pinned guest.
    pub(crate) fn visit_statements(
        &self,
        phase: Phase,
        mut visit: impl FnMut(&str, &[u8]) -> Result<()>,
    ) -> Result<()> {
        if matches!(phase, Phase::Casts | Phase::Chain) {
            for slot in 0..self.count {
                let name = format!("cast-{slot}");
                let expected = self.cast_statement(slot);
                let journal = bytes(&self.public.join(format!("{name}.journal")), expected.len())?;
                ensure!(
                    journal == expected,
                    "cast journal disagrees with frozen board at slot {slot}"
                );
                visit(&name, &expected)?;
            }
        }
        let stages = match phase {
            Phase::Casts => 0..0,
            Phase::Stage(s) => s..s + 1,
            Phase::Chain => 0..3,
            Phase::Board(_) => anyhow::bail!("a board root cannot certify proofs"),
        };
        for stage in stages {
            let mut tags = HashSet::with_capacity(self.count as usize);
            for slot in 0..self.count {
                let name = format!("row-{stage}-{slot}");
                let journal = fixed::<290>(&self.public.join(format!("{name}.journal")))?;
                let raw_tag: Hash = journal[journal.len() - HASH_SIZE..].try_into()?;
                let expected = self.row_statement(stage, slot, &raw_tag);
                ensure!(
                    journal.as_slice() == expected,
                    "row journal disagrees with frozen board at stage {stage}, slot {slot}"
                );
                ensure!(tags.insert(raw_tag), "duplicate tag on stage {stage}");
                visit(&name, &expected)?;
            }
        }
        Ok(())
    }
}
