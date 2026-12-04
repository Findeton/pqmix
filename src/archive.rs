use crate::group::{Digest, Transcript, bytes, field, g1, g2, invalid};
use crate::proof::{Branch, Proof};
use crate::threshold::PublicKey;
use bls12_381::{G1Affine, G2Affine, G2Projective as G2, Scalar};
use std::io::{self, Read, Write};

const MAGIC: &[u8; 8] = b"PQPPAT01";
pub const MAX_BALLOTS: usize = 1024;
pub const MAX_CHOICES: u8 = 16;
pub(crate) const MIXERS: usize = 3;

#[derive(Clone, Copy)]
pub(crate) struct Header {
    pub n: usize,
    pub choices: u8,
    pub session: [u8; 32],
    pub key: PublicKey,
}
impl Header {
    pub fn check_size(n: usize, choices: u8) -> io::Result<()> {
        if !(1..=MAX_BALLOTS).contains(&n) || !(2..=MAX_CHOICES).contains(&choices) {
            return Err(invalid("unsupported ballot count or menu"));
        }
        Ok(())
    }
    pub fn padded(self) -> usize {
        self.n.next_power_of_two().max(2)
    }
    pub fn allowed(self, slot: usize) -> std::ops::RangeInclusive<u8> {
        if slot < self.n {
            1..=self.choices
        } else {
            0..=0
        }
    }
    pub fn encode(self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(141);
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&(self.n as u32).to_le_bytes());
        buf.push(self.choices);
        buf.extend_from_slice(&self.session);
        for p in [self.key.y, self.key.slope] {
            buf.extend_from_slice(&G1Affine::from(p).to_compressed());
        }
        buf
    }
    pub fn read(r: &mut impl Read) -> io::Result<Self> {
        if &bytes::<8>(r)? != MAGIC {
            return Err(invalid("unknown archive profile"));
        }
        let n = u32::from_le_bytes(bytes(r)?) as usize;
        let [choices] = bytes(r)?;
        Self::check_size(n, choices)?;
        let session = bytes(r)?;
        let key = PublicKey {
            y: g1(r)?,
            slope: g1(r)?,
        };
        key.validate()?;
        Ok(Self {
            n,
            choices,
            session,
            key,
        })
    }
    pub fn id(self) -> Digest {
        let mut t = Transcript::new(b"election header");
        t.add(&self.encode());
        t.digest()
    }
}

pub(crate) type PublicProof = Proof<Scalar>;
#[derive(Clone)]
pub(crate) struct Cast {
    pub d: G2,
    pub proof: PublicProof,
}
pub(crate) struct Switch {
    pub out: [G2; 2],
    pub proof: PublicProof,
}

fn append_proof(buf: &mut Vec<u8>, p: &PublicProof) {
    for branch in p {
        buf.extend_from_slice(&branch.e.to_bytes());
        for z in &branch.z {
            buf.extend_from_slice(&z.to_bytes());
        }
    }
}
fn read_proof(r: &mut impl Read, branches: usize, lanes: usize) -> io::Result<PublicProof> {
    (0..branches)
        .map(|_| {
            let e = field(r)?;
            let z = (0..lanes).map(|_| field(r)).collect::<io::Result<_>>()?;
            Ok(Branch { e, z })
        })
        .collect()
}
impl Cast {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(96 + 64 * self.proof.len());
        buf.extend_from_slice(&G2Affine::from(self.d).to_compressed());
        append_proof(&mut buf, &self.proof);
        buf
    }
    pub fn read(r: &mut impl Read, branches: usize) -> io::Result<Self> {
        Ok(Self {
            d: g2(r)?,
            proof: read_proof(r, branches, 1)?,
        })
    }
}
impl Switch {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(384);
        for d in self.out {
            buf.extend_from_slice(&G2Affine::from(d).to_compressed());
        }
        append_proof(&mut buf, &self.proof);
        buf
    }
    pub fn read(r: &mut impl Read) -> io::Result<Self> {
        Ok(Self {
            out: [g2(r)?, g2(r)?],
            proof: read_proof(r, 2, 2)?,
        })
    }
}
pub(crate) fn board_pin(header: Header, casts: &[Cast]) -> Digest {
    let mut t = Transcript::new(b"frozen public input");
    t.add(&header.encode());
    for c in casts {
        t.add(&c.encode());
    }
    t.digest()
}
pub(crate) fn add_record(
    writer: &mut impl Write,
    layer: &mut Transcript,
    bytes: &[u8],
) -> io::Result<()> {
    writer.write_all(bytes)?;
    layer.add(bytes);
    Ok(())
}
