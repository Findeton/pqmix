//! Fixed public inputs and optional private witness reconstruction for the batch CLI and election role.
//! Callers provide independently authenticated pins and separately verify the cryptographic argument.
use anyhow::{anyhow, ensure, Context, Result};
use pqmix_relation::{self as rel, Hash, Opening};
use pqmix_specialized::batch;
use std::{
    collections::HashSet,
    fs::{File, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
#[path = "../io/src/election_argument.rs"]
pub mod election_argument;
#[path = "../io/src/storage.rs"]
mod storage;
use storage::BoardBytes;

pub struct StagePins {
    pub roster: Hash,
    pub anchor: Hash,
    pub predecessor_root: Hash,
    pub successor_root: Hash,
}

pub fn open_regular(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    ensure!(
        f.metadata()?.is_file(),
        "expected a regular file: {}",
        path.display()
    );
    Ok(f)
}
pub(crate) fn checked<T>(v: std::result::Result<T, &'static str>) -> Result<T> {
    v.map_err(|e| anyhow!(e))
}

/// FIPS 203 §7.2, eq. (7.1), specialized to k=4. Re-encoding the
/// 12-bit coefficients after reduction preserves the input iff each is < q.
/// The trailing 32-byte matrix seed is unrestricted for this type check.
pub fn validate_mlkem1024_public_key(bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() == rel::KEY_BYTES,
        "incorrect ML-KEM-1024 key length"
    );
    for pair in bytes[..rel::KEY_BYTES - 32].chunks_exact(3) {
        let first = u16::from(pair[0]) | (u16::from(pair[1] & 15) << 8);
        let second = u16::from(pair[1] >> 4) | (u16::from(pair[2]) << 4);
        ensure!(
            first < 3329 && second < 3329,
            "noncanonical registered ML-KEM-1024 key"
        );
    }
    Ok(())
}

fn fixed_file(path: &Path, size: usize) -> Result<Vec<u8>> {
    let mut f = open_regular(path)?;
    ensure!(
        f.metadata()?.len() == size as u64,
        "wrong fixed file length for {}",
        path.display()
    );
    let mut v = Vec::new();
    v.try_reserve_exact(size)
        .context("allocating fixed-size public or private input")?;
    v.resize(size, 0);
    f.read_exact(&mut v)?;
    ensure!(
        f.read(&mut [0])? == 0,
        "trailing data in {}",
        path.display()
    );
    Ok(v)
}

pub struct BatchPublic {
    n: u32,
    stage: u8,
    session: [u8; 32],
    ids: [Hash; 6],
    commitments: [Hash; 3],
    inputs: BoardBytes,
    outputs: BoardBytes,
}

impl BatchPublic {
    pub fn read(path: &Path, n: u32, stage: u8) -> Result<Self> {
        ensure!(
            (1..=rel::MAX_BALLOTS).contains(&n) && stage < 3,
            "count or stage outside the admitted range"
        );
        let session = fixed_file(&path.join("session.bin"), 32)?
            .try_into()
            .expect("checked fixed session");
        let raw = fixed_file(&path.join("keys.bin"), 6 * rel::KEY_BYTES)?;
        let mut ids = [[0; 48]; 6];
        let mut seen = HashSet::new();
        for (i, k) in raw.chunks_exact(rel::KEY_BYTES).enumerate() {
            validate_mlkem1024_public_key(k)?;
            ids[i] = rel::hash(&[k]);
            ensure!(seen.insert(ids[i]), "registered key IDs must be distinct");
        }
        let raw = fixed_file(&path.join("tag-commitments.bin"), 3 * 48)?;
        let commitments = std::array::from_fn(|i| {
            raw[i * 48..(i + 1) * 48]
                .try_into()
                .expect("checked commitment length")
        });
        let board = |s| -> Result<BoardBytes> {
            BoardBytes::read(
                &path.join(format!("board-{s}.bin")),
                (n as usize)
                    .checked_mul(checked(rel::board_width(s))?)
                    .context("board size overflow")?,
            )
        };
        Ok(Self {
            n,
            stage,
            session,
            ids,
            commitments,
            inputs: board(stage)?,
            outputs: board(stage + 1)?,
        })
    }

    pub fn predecessor_bytes(&self) -> &[u8] {
        &self.inputs
    }

    pub fn successor_bytes(&self) -> &[u8] {
        &self.outputs
    }

    #[allow(
        dead_code,
        reason = "the standalone CLI and public resource tool embed this same reader; only the latter reports storage modes"
    )]
    pub fn board_backings(&self) -> [&'static str; 2] {
        [self.inputs.backing(), self.outputs.backing()]
    }

    pub fn candidate_pins(&self) -> Result<StagePins> {
        let roster = rel::roster_digest(&self.session, &self.ids, &self.commitments);
        let before = checked(batch::board_root(
            &self.session,
            self.stage,
            self.n,
            self.predecessor_bytes(),
        ))?;
        self.inputs.after_scan();
        let after = checked(batch::board_root(
            &self.session,
            self.stage + 1,
            self.n,
            self.successor_bytes(),
        ))?;
        self.outputs.after_scan();
        let anchor = batch::stage_anchor(&roster, self.stage, self.n, &before, &after);
        Ok(StagePins {
            roster,
            anchor,
            predecessor_root: before,
            successor_root: after,
        })
    }

    pub fn freeze(&self, roster: &Hash, anchor: &Hash) -> Result<batch::FrozenStage<'_>> {
        let frozen = checked(batch::FrozenStage::new(
            &self.session,
            &self.ids,
            &self.commitments,
            self.stage,
            self.n,
            &self.inputs,
            &self.outputs,
            roster,
            anchor,
        ))?;
        self.inputs.after_scan();
        self.outputs.after_scan();
        Ok(frozen)
    }

    pub fn witness(
        &self,
        f: &batch::FrozenStage<'_>,
        dir: &Path,
    ) -> Result<(Vec<Opening>, Vec<bool>)> {
        let depth = self.n.next_power_of_two().ilog2() as usize;
        // Original typed private row header through K||R plus its two paths.
        let width = 614 + checked(rel::board_width(self.stage))? + depth * 2 * 48;
        let mut opens = Vec::new();
        opens
            .try_reserve_exact(self.n as usize)
            .context("allocating private openings")?;
        opens.resize(self.n as usize, [0; 64]);
        let mut order = Vec::new();
        order
            .try_reserve_exact(self.n as usize)
            .context("allocating private indices")?;
        for o in 0..self.n {
            let row = fixed_file(&dir.join(format!("row-{}-{o}.witness", self.stage)), width)?;
            let (i, key) = checked(batch::existing_row_opening(f, o, &row))?;
            *opens.get_mut(i).context("witness input outside batch")? = key;
            order.push(i);
        }
        Ok((opens, checked(batch::waksman_controls(&order))?))
    }
}
