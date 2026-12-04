//! Reproduce the public format sample from a dedicated, deliberately public test
//! seed. Production transport always reads new entropy. The archived bytes were
//! recorded before this transport was ported to Rust.
use hmac::{Hmac, Mac};
use ml_kem::{kem::KeyExport, DecapsulationKey1024, Seed};
use pqmix_kem::{
    freeze_terminal, open_recipient, parse_root, recipient_opening, write_terminal, TerminalHeader,
};
use pqmix_relation as rel;
use sha2::{Digest, Sha256, Sha384};
use std::{array, io::Cursor};
const GOLDEN: &[u8] = include_bytes!("../../testdata/terminal-mlkem1024-n1.pqmx");

struct PublicTestStream<'a> {
    seed: &'a [u8; 32],
    label: &'static [u8],
    index: u32,
    counter: u32,
    block: [u8; 48],
    pos: usize,
}
impl<'a> PublicTestStream<'a> {
    fn new(seed: &'a [u8; 32], label: &'static [u8], index: u32) -> Self {
        Self {
            seed,
            label,
            index,
            counter: 0,
            block: [0; 48],
            pos: 48,
        }
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        array::from_fn(|_| {
            if self.pos == self.block.len() {
                let mut m = Hmac::<Sha384>::new_from_slice(self.seed).unwrap();
                m.update(b"pqmix/private-fixture/v1/");
                m.update(&(self.label.len() as u32).to_be_bytes());
                m.update(self.label);
                m.update(&self.index.to_be_bytes());
                m.update(&self.counter.to_be_bytes());
                self.counter += 1;
                self.block = m.finalize().into_bytes().into();
                self.pos = 0;
            }
            let b = self.block[self.pos];
            self.pos += 1;
            b
        })
    }
    fn slope(&mut self) -> u16 {
        loop {
            let w = u32::from_be_bytes(self.bytes());
            if w != u32::MAX {
                return (w % 257) as u16;
            }
        }
    }
}
#[test]
fn rust_reconstructs_every_byte_of_the_archived_public_test_ballot() {
    let seed: [u8; 32] = Sha256::digest(b"pqmix public terminal format vector v1").into();
    let session = PublicTestStream::new(&seed, b"session", 0).bytes();
    let keys: [DecapsulationKey1024; 6] = array::from_fn(|i| {
        DecapsulationKey1024::from_seed(Seed::from(
            PublicTestStream::new(&seed, b"keygen", i as u32).bytes::<64>(),
        ))
    });
    let pks = keys
        .each_ref()
        .map(|k| k.encapsulation_key().to_bytes().to_vec());
    let ids = pks.each_ref().map(|pk| rel::hash(&[pk]));
    let mut stream = PublicTestStream::new(&seed, b"ballot-private-coins", 0);
    let slopes = array::from_fn(|_| stream.slope());
    let coins = array::from_fn(|_| (stream.bytes(), stream.bytes()));
    let mut label = [0; 30];
    label[0] = 1;
    let (mut row, _sender_openings) = rel::form_cast(
        &session,
        &pks.each_ref().map(Vec::as_slice),
        &label,
        &slopes,
        &coins,
    )
    .unwrap();
    for stage in 0..3 {
        row = open_recipient(&keys[stage], &session, &ids[stage], stage, &row).unwrap()
    }
    let header = TerminalHeader::new(1, [1, 2], session, ids).unwrap();
    let pin = freeze_terminal(&header, &row[..]).unwrap();
    assert_eq!(
        pin,
        parse_root(include_str!("../../testdata/terminal-mlkem1024-n1.root").trim()).unwrap()
    );
    let mut bytes = Vec::new();
    let counts = write_terminal(&header, &pin, Cursor::new(row), &mut bytes, |_, i, part| {
        let role = 3 + i;
        recipient_opening(&keys[role], &session, &ids[role], role, part)
    })
    .unwrap();
    assert_eq!(counts, [1, 0, 0]);
    assert_eq!(bytes, GOLDEN);
}
