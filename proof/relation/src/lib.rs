#![no_std]
//! Pure relations for the committed ML-KEM-1024 synthetic ballot profile.
extern crate alloc;
use alloc::vec::Vec;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha384};

mod envelope;
pub use envelope::{form_cast, open_record, Coins, Opening, CAST_WIDTH, OVERHEAD};

pub type Result<T> = core::result::Result<T, &'static str>;
pub type Hash = [u8; 48];
pub const KEY_BYTES: usize = 1568;
pub const MAX_BALLOTS: u32 = 100_000;
pub const WITNESS_HEADER: &[u8; 8] = b"PQMXW01\0";
pub const JOURNAL_HEADER: &[u8; 8] = b"PQMXJ01\0";

pub fn hash(parts: &[&[u8]]) -> Hash {
    let mut h = Sha384::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn roster_digest(session: &[u8; 32], ids: &[Hash; 6], tag_commitments: &[Hash; 3]) -> Hash {
    let mut h = Sha384::new();
    h.update(b"pqmix/proof/v1/roster");
    h.update(session);
    for part in ids.iter().chain(tag_commitments.iter()) {
        h.update(part);
    }
    h.finalize().into()
}

pub fn tag_commitment(session: &[u8; 32], stage: u8, key: &[u8; 32], blind: &[u8; 32]) -> Hash {
    hash(&[b"pqmix/proof/v1/tag-key", session, &[stage], key, blind])
}

pub fn tag(
    session: &[u8; 32],
    roster: &Hash,
    stage: u8,
    root: &Hash,
    index: u32,
    key: &[u8; 32],
) -> Hash {
    let mut mac = Hmac::<Sha384>::new_from_slice(key).expect("fixed HMAC key");
    for data in [
        b"pqmix/proof/v1/tag".as_slice(),
        session,
        roster,
        &[stage],
        root,
        &index.to_be_bytes(),
    ] {
        mac.update(data);
    }
    mac.finalize().into_bytes().into()
}

pub fn leaf(session: &[u8; 32], board: u8, count: u32, index: u32, row_digest: &Hash) -> Hash {
    hash(&[
        b"pqmix/proof/v1/leaf",
        session,
        &[board],
        &count.to_be_bytes(),
        &index.to_be_bytes(),
        row_digest,
    ])
}
pub fn pad(session: &[u8; 32], board: u8, count: u32, index: u32) -> Hash {
    hash(&[
        b"pqmix/proof/v1/pad",
        session,
        &[board],
        &count.to_be_bytes(),
        &index.to_be_bytes(),
    ])
}
pub fn node(left: &Hash, right: &Hash) -> Hash {
    hash(&[b"pqmix/proof/v1/node", left, right])
}

pub fn board_width(board: u8) -> Result<usize> {
    if board > 3 {
        return Err("invalid board number");
    }
    Ok(CAST_WIDTH - usize::from(board) * OVERHEAD)
}

pub fn path_root(
    session: &[u8; 32],
    board: u8,
    count: u32,
    index: u32,
    digest: &Hash,
    siblings: &[Hash],
) -> Result<Hash> {
    if count == 0 || count > MAX_BALLOTS || index >= count || board > 3 {
        return Err("invalid board position");
    }
    if siblings.len() != count.next_power_of_two().trailing_zeros() as usize {
        return Err("incorrect path depth");
    }
    let mut current = leaf(session, board, count, index, digest);
    for (k, sibling) in siblings.iter().enumerate() {
        current = if (index >> k) & 1 == 0 {
            node(&current, sibling)
        } else {
            node(sibling, &current)
        };
    }
    Ok(current)
}

pub fn cast_journal(
    session: &[u8; 32],
    roster: &Hash,
    slot: u32,
    credential: &[u8; 32],
    ciphertext_digest: &Hash,
) -> Vec<u8> {
    [
        JOURNAL_HEADER.as_slice(),
        b"C",
        session,
        roster,
        &slot.to_be_bytes(),
        credential,
        ciphertext_digest,
    ]
    .concat()
}
pub fn row_journal(
    session: &[u8; 32],
    roster: &Hash,
    count: u32,
    stage: u8,
    output_index: u32,
    predecessor: &Hash,
    successor: &Hash,
    output_digest: &Hash,
    nullifier: &Hash,
) -> Vec<u8> {
    [
        JOURNAL_HEADER.as_slice(),
        b"R",
        session,
        roster,
        &count.to_be_bytes(),
        &[stage],
        &output_index.to_be_bytes(),
        predecessor,
        successor,
        output_digest,
        nullifier,
    ]
    .concat()
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let (prefix, tail) = self.0.split_at_checked(n).ok_or("truncated witness")?;
        self.0 = tail;
        Ok(prefix)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.bytes(N)?.try_into().map_err(|_| "invalid length")
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }
    fn hashes<const N: usize>(&mut self) -> Result<[Hash; N]> {
        let mut a = [[0; 48]; N];
        for h in &mut a {
            *h = self.fixed()?;
        }
        Ok(a)
    }
    fn path(&mut self, depth: usize) -> Result<Vec<Hash>> {
        (0..depth).map(|_| self.fixed()).collect()
    }
}

fn cast(r: &mut Reader<'_>, session: &[u8; 32]) -> Result<Vec<u8>> {
    let mut pks = [&[][..]; 6];
    for pk in &mut pks {
        *pk = r.bytes(KEY_BYTES)?;
    }
    let ids = pks.map(|pk| hash(&[pk]));
    let roster = roster_digest(session, &ids, &r.hashes()?);
    let slot = r.u32()?;
    if slot >= MAX_BALLOTS {
        return Err("slot out of range");
    }
    let credential = r.fixed()?;
    let payload = r.fixed()?;
    let mut slopes = [0; 30];
    for a in &mut slopes {
        *a = u16::from_le_bytes(r.fixed()?);
    }
    let mut coins = [([0; 32], [0; 12]); 6];
    for pair in &mut coins {
        *pair = (r.fixed()?, r.fixed()?);
    }
    let (ballot, _) = form_cast(session, &pks, &payload, &slopes, &coins)?;
    Ok(cast_journal(
        session,
        &roster,
        slot,
        &credential,
        &hash(&[&ballot]),
    ))
}

fn row(r: &mut Reader<'_>, session: &[u8; 32]) -> Result<Vec<u8>> {
    let ids = r.hashes::<6>()?;
    let commitments = r.hashes::<3>()?;
    let roster = roster_digest(session, &ids, &commitments);
    let count = r.u32()?;
    if count == 0 || count > MAX_BALLOTS {
        return Err("invalid board length");
    }
    let stage = r.fixed::<1>()?[0];
    if stage >= 3 {
        return Err("invalid mixer");
    }
    let i = r.u32()?;
    let o = r.u32()?;
    if i >= count || o >= count {
        return Err("position out of range");
    }
    let key = r.fixed()?;
    let blind = r.fixed()?;
    if tag_commitment(session, stage, &key, &blind) != commitments[usize::from(stage)] {
        return Err("wrong stage tag key");
    }
    let opening = r.fixed()?;
    let input = r.bytes(board_width(stage)?)?;
    let depth = count.next_power_of_two().trailing_zeros() as usize;
    let predecessor = path_root(session, stage, count, i, &hash(&[input]), &r.path(depth)?)?;
    let output = open_record(
        session,
        &ids[usize::from(stage)],
        usize::from(stage),
        input,
        &opening,
    )?;
    let output_digest = hash(&[&output]);
    let successor = path_root(
        session,
        stage + 1,
        count,
        o,
        &output_digest,
        &r.path(depth)?,
    )?;
    let nullifier = tag(session, &roster, stage, &predecessor, i, &key);
    Ok(row_journal(
        session,
        &roster,
        count,
        stage,
        o,
        &predecessor,
        &successor,
        &output_digest,
        &nullifier,
    ))
}

/// Compute the bytes which a successful guest commits as its public journal.
/// Every field has one encoding. The caller must compare these bytes to a statement
/// reconstructed from the authenticated, independently acquired public boards.
pub fn evaluate(private: &[u8]) -> Result<Vec<u8>> {
    let mut r = Reader(private);
    if r.bytes(8)? != WITNESS_HEADER {
        return Err("unknown witness format");
    }
    let kind = r.fixed::<1>()?[0];
    let session = r.fixed()?;
    let journal = match kind {
        b'C' => cast(&mut r, &session)?,
        b'R' => row(&mut r, &session)?,
        _ => return Err("unknown witness kind"),
    };
    if !r.0.is_empty() {
        return Err("trailing witness data");
    }
    Ok(journal)
}

#[cfg(feature = "host-opening")]
pub use envelope::derive_opening;
