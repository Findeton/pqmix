use crate::invalid;
use pqmix_relation as rel;
use serde::Serialize;
use sha2::{Digest, Sha384};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::path::Path;

pub type Hash = [u8; 48];
pub type Opening = [u8; 64];
pub type Quorum = [u8; 2];
pub const HEADER_BYTES: usize = 335;
pub const FINAL_WIDTH: usize = 3 * (rel::OVERHEAD + 60);
const MAGIC: &[u8; 8] = b"PQMXKEM\x01";
const ROOT_DOMAIN: &[u8] = b"pqmix/terminal-board/v1";

pub fn parse_quorum(text: &str) -> io::Result<Quorum> {
    match text {
        "12" => Ok([1, 2]),
        "13" => Ok([1, 3]),
        "23" => Ok([2, 3]),
        _ => Err(invalid("choose distinct ordered trustees 12, 13 or 23")),
    }
}
pub fn parse_root(text: &str) -> io::Result<Hash> {
    let mut root = [0; 48];
    hex::decode_to_slice(text, &mut root)
        .map_err(|_| invalid("terminal root needs 96 hex digits"))?;
    Ok(root)
}
pub fn hex_digest(hash: &Hash) -> String {
    hex::encode(hash)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalHeader {
    pub count: u32,
    pub quorum: Quorum,
    pub session: [u8; 32],
    /// SHA-384 of each public key, in mixer 0..2 then trustee 0..2 order.
    pub key_ids: [Hash; 6],
}
impl TerminalHeader {
    pub fn new(
        count: u32,
        quorum: Quorum,
        session: [u8; 32],
        key_ids: [Hash; 6],
    ) -> io::Result<Self> {
        let header = Self {
            count,
            quorum,
            session,
            key_ids,
        };
        header.validate()?;
        Ok(header)
    }
    fn validate(&self) -> io::Result<()> {
        if !(1..=rel::MAX_BALLOTS).contains(&self.count) {
            return Err(invalid("invalid ballot count"));
        }
        if !matches!(self.quorum, [1, 2] | [1, 3] | [2, 3]) {
            return Err(invalid("invalid terminal quorum"));
        }
        for i in 0..self.key_ids.len() {
            if self.key_ids[..i].contains(&self.key_ids[i]) {
                return Err(invalid("duplicate recipient key identifier"));
            }
        }
        Ok(())
    }
    fn bytes(&self) -> io::Result<[u8; HEADER_BYTES]> {
        self.validate()?;
        let mut out = [0u8; HEADER_BYTES];
        out[..8].copy_from_slice(MAGIC);
        out[8] = 1;
        out[9..13].copy_from_slice(&self.count.to_be_bytes());
        out[13..15].copy_from_slice(&self.quorum);
        out[15..47].copy_from_slice(&self.session);
        for (slot, id) in out[47..].chunks_exact_mut(48).zip(&self.key_ids) {
            slot.copy_from_slice(id)
        }
        Ok(out)
    }
    pub fn read(mut r: impl Read) -> io::Result<Self> {
        let mut buf = [0; HEADER_BYTES];
        r.read_exact(&mut buf)?;
        if &buf[..8] != MAGIC || buf[8] != 1 {
            return Err(invalid("unsupported terminal version or KEM suite"));
        }
        let mut keys = [[0; 48]; 6];
        for (dst, src) in keys.iter_mut().zip(buf[47..].chunks_exact(48)) {
            dst.copy_from_slice(src)
        }
        Self::new(
            u32::from_be_bytes(buf[9..13].try_into().unwrap()),
            buf[13..15].try_into().unwrap(),
            buf[15..47].try_into().unwrap(),
            keys,
        )
    }
    pub fn write(&self, mut w: impl Write) -> io::Result<()> {
        w.write_all(&self.bytes()?)
    }
    fn hasher(&self) -> io::Result<Sha384> {
        let mut h = Sha384::new();
        h.update(ROOT_DOMAIN);
        h.update(self.bytes()?);
        Ok(h)
    }
}
pub(crate) fn eof(r: &mut impl Read) -> io::Result<()> {
    let mut tail = [0; 1];
    loop {
        match r.read(&mut tail) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(invalid("unexpected trailing bytes")),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}
fn scan_board(
    header: &TerminalHeader,
    board: impl Read,
    mut visit: impl FnMut(&[u8]),
) -> io::Result<Hash> {
    let mut h = header.hasher()?;
    let mut r = BufReader::with_capacity(128 * 1024, board);
    let mut row = [0u8; FINAL_WIDTH];
    for _ in 0..header.count {
        r.read_exact(&mut row)?;
        h.update(row.as_slice());
        visit(&row)
    }
    eof(&mut r)?;
    Ok(h.finalize().into())
}
/// Compute the pin from the exact frozen ciphertext board before opening.
pub fn freeze_terminal(header: &TerminalHeader, board: impl Read) -> io::Result<Hash> {
    scan_board(header, board, |_| {})
}
fn label_from_pair(pair: Quorum, shares: [Vec<u8>; 2]) -> io::Result<usize> {
    if shares.iter().any(|s| s.len() != 60) {
        return Err(invalid("invalid opened share width"));
    }
    let i = i32::from(pair[0]);
    let j = i32::from(pair[1]);
    let inverse = if j - i == 2 { 129 } else { 1 };
    let mut choice = 0;
    for c in 0..30 {
        let val = |s: &[u8]| i32::from(u16::from_le_bytes([s[2 * c], s[2 * c + 1]]));
        let (a, b) = (val(&shares[0]), val(&shares[1]));
        if a >= 257 || b >= 257 {
            return Err(invalid("noncanonical field element"));
        }
        let m = ((j * a - i * b) * inverse).rem_euclid(257);
        if c == 0 && (1..=3).contains(&m) {
            choice = (m - 1) as usize
        } else if c == 0 || m != 0 {
            return Err(invalid("noncanonical synthetic ballot"));
        }
    }
    Ok(choice)
}
fn slot(row: &[u8], i: usize) -> &[u8] {
    let w = FINAL_WIDTH / 3;
    &row[i * w..(i + 1) * w]
}
fn check_row(h: &TerminalHeader, row: &[u8], openings: &[Opening; 2]) -> io::Result<usize> {
    let get = |k: usize| {
        let i = usize::from(h.quorum[k] - 1);
        rel::open_record(
            &h.session,
            &h.key_ids[3 + i],
            3 + i,
            slot(row, i),
            &openings[k],
        )
        .map_err(invalid)
    };
    label_from_pair(h.quorum, [get(0)?, get(1)?])
}

/// The writer is private staging. Use publish_new to expose the complete file.
/// The callback receives the zero-based row and trustee plus that trustee's envelope.
/// Validate the entire existing pin before asking any trustee for an opening.
pub fn write_terminal<B: Read + Seek, W: Write>(
    header: &TerminalHeader,
    pin: &Hash,
    mut board: B,
    output: W,
    mut opening: impl FnMut(u32, usize, &[u8]) -> io::Result<Opening>,
) -> io::Result<[u32; 3]> {
    header.validate()?;
    board.rewind()?;
    let mut row_pins = Vec::with_capacity(header.count as usize);
    let actual = scan_board(header, &mut board, |row| row_pins.push(rel::hash(&[row])))?;
    if actual != *pin {
        return Err(invalid("terminal board root mismatch"));
    }
    board.rewind()?;
    let mut r = BufReader::with_capacity(128 * 1024, board);
    let mut w = BufWriter::with_capacity(128 * 1024, output);
    header.write(&mut w)?;
    let mut row = [0u8; FINAL_WIDTH];
    let mut counts = [0; 3];
    for (n, row_pin) in row_pins.iter().enumerate() {
        r.read_exact(&mut row)?;
        if rel::hash(&[&row]) != *row_pin {
            return Err(invalid("terminal board changed after freezing"));
        }
        let mut keys = [[0; 64]; 2];
        for (k, id) in header.quorum.iter().enumerate() {
            let i = usize::from(*id - 1);
            keys[k] = opening(n as u32, i, slot(&row, i))?
        }
        counts[check_row(header, &row, &keys)?] += 1;
        w.write_all(&row)?;
        w.write_all(&keys[0])?;
        w.write_all(&keys[1])?;
    }
    eof(&mut r)?;
    w.flush()?;
    Ok(counts)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verification {
    pub terminal_root: String,
    pub ballots: u32,
    pub quorum: String,
    pub counts: [u32; 3],
    pub terminal_openings: &'static str,
    pub cast_proofs_verified: bool,
    pub shuffle_proofs_verified: bool,
}
impl Verification {
    pub(crate) fn new(h: &TerminalHeader, pin: &Hash, counts: [u32; 3]) -> Self {
        Self {
            terminal_root: hex_digest(pin),
            ballots: h.count,
            quorum: format!("{}{}", h.quorum[0], h.quorum[1]),
            counts,
            terminal_openings: "verified",
            cast_proofs_verified: false,
            shuffle_proofs_verified: false,
        }
    }
}
/// Authenticate the ordered terminal board and the selected pair's openings.
/// The caller obtains its independent board pin before the openings are released.
pub fn verify_terminal(reader: impl Read, pin: &Hash) -> io::Result<Verification> {
    let mut r = BufReader::with_capacity(128 * 1024, reader);
    let header = TerminalHeader::read(&mut r)?;
    let mut h = header.hasher()?;
    let mut row = [0; FINAL_WIDTH];
    let mut keys = [[0; 64]; 2];
    let mut counts = [0; 3];
    for _ in 0..header.count {
        r.read_exact(&mut row)?;
        r.read_exact(&mut keys[0])?;
        r.read_exact(&mut keys[1])?;
        counts[check_row(&header, &row, &keys)?] += 1;
        h.update(row.as_slice());
    }
    eof(&mut r)?;
    let actual: Hash = h.finalize().into();
    if actual != *pin {
        return Err(invalid("terminal board root mismatch"));
    }
    Ok(Verification::new(&header, pin, counts))
}
/// Keep temporary bytes private and publish a completed file without replacing
/// an existing path. A failed writer or final collision discards temporary bytes.
pub fn publish_new<T>(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<T>,
) -> io::Result<T> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    let result = write(tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn two(a: u16, b: u16, pad: u16) -> [Vec<u8>; 2] {
        [a, b].map(|symbol| {
            let mut s = vec![0u8; 60];
            s[..2].copy_from_slice(&symbol.to_le_bytes());
            s[2..4].copy_from_slice(&pad.to_le_bytes());
            s
        })
    }
    #[test]
    fn canonicality_is_checked_after_opening() {
        assert_eq!(label_from_pair([1, 2], two(1, 1, 0)).unwrap(), 0);
        for (a, b, pad, want) in [
            (257, 1, 0, "noncanonical field element"),
            (0, 1, 0, "noncanonical synthetic ballot"),
            (4, 4, 0, "noncanonical synthetic ballot"),
            (1, 1, 1, "noncanonical synthetic ballot"),
        ] {
            assert_eq!(
                label_from_pair([1, 2], two(a, b, pad))
                    .unwrap_err()
                    .to_string(),
                want
            );
        }
        assert!(label_from_pair([1, 2], [vec![0; 59], vec![0; 60]]).is_err());
    }
}
