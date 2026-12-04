//! Full six-recipient cast over the publication's fixed ML-KEM-1024 wire format.
use crate::circuit::{Bit, Byte, Circuit};
use crate::mlkem::{encaps, RosterCache};
use crate::symmetric::{aes256_gcm_encrypt, hkdf_expand_sha384, hkdf_extract_sha384, sha384};
use pqmix_relation as rel;
use rel::{Coins, Hash, CAST_WIDTH, KEY_BYTES, MAX_BALLOTS, OVERHEAD};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

pub const INPUT_BITS: usize = 2 + 30 * 9 + 6 * (32 + 12) * 8;
pub const JOURNAL_BYTES: usize = 173;
pub const FIXTURE_BYTES: usize = 9_983;

const DOMAINS: [&[u8]; 6] = [
    b"pqmix-research-envelope-v1/mlkem1024/mixer/0",
    b"pqmix-research-envelope-v1/mlkem1024/mixer/1",
    b"pqmix-research-envelope-v1/mlkem1024/mixer/2",
    b"pqmix-research-envelope-v1/mlkem1024/trustee/0",
    b"pqmix-research-envelope-v1/mlkem1024/trustee/1",
    b"pqmix-research-envelope-v1/mlkem1024/trustee/2",
];

/// Append the actual 1,568-byte KEM ciphertext before hashing this native envelope prefix.
pub fn context_prefix(
    session: &[u8; 32],
    key_id: &Hash,
    role: usize,
) -> Result<Vec<u8>, &'static str> {
    let domain = DOMAINS.get(role).ok_or("invalid recipient role")?;
    let mut bytes = b"pqmix/committed-envelope/v1/context".to_vec();
    for value in [session.as_slice(), *domain, key_id.as_slice()] {
        bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
        bytes.extend_from_slice(value);
    }
    bytes.extend_from_slice(&(KEY_BYTES as u32).to_be_bytes());
    Ok(bytes)
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn fixed_file<const N: usize>(path: &Path) -> io::Result<[u8; N]> {
    let mut file = File::open(path)?;
    let mut value = [0; N];
    file.read_exact(&mut value)?;
    if file.read(&mut [0])? != 0 {
        return Err(invalid("trailing fixture data"));
    }
    Ok(value)
}

fn indexed_file<const WIDTH: usize>(path: &Path, count: u32, slot: u32) -> io::Result<[u8; WIDTH]> {
    if !(1..=MAX_BALLOTS).contains(&count) || slot >= count {
        return Err(invalid("invalid cast board index or count"));
    }
    let mut file = File::open(path)?;
    if file.metadata()?.len() != u64::from(count) * WIDTH as u64 {
        return Err(invalid("incorrect board length"));
    }
    file.seek(SeekFrom::Start(u64::from(slot) * WIDTH as u64))?;
    let mut row = [0; WIDTH];
    file.read_exact(&mut row)?;
    Ok(row)
}

/// Reusable public expansion. Its digest covers the session, six ordered key IDs and three tag commitments.
pub struct CastRoster {
    session: [u8; 32],
    ids: [Hash; 6],
    tag_commitments: [Hash; 3],
    keys: RosterCache,
}

impl CastRoster {
    pub fn authenticate(
        session: &[u8; 32],
        keys: &[Vec<u8>; 6],
        tag_commitments: &[Hash; 3],
        trusted_roster: &Hash,
    ) -> Result<Self, &'static str> {
        let cache = RosterCache::authenticate(session, keys, tag_commitments, trusted_roster)?;
        let ids = std::array::from_fn(|i| rel::hash(&[&keys[i]]));
        Ok(Self {
            session: *session,
            ids,
            tag_commitments: *tag_commitments,
            keys: cache,
        })
    }
    pub fn load(public: &Path, trusted_roster: &Hash) -> io::Result<Self> {
        let session = fixed_file::<32>(&public.join("session.bin"))?;
        let raw_keys = fixed_file::<{ 6 * KEY_BYTES }>(&public.join("keys.bin"))?;
        let keys = std::array::from_fn(|i| raw_keys[i * KEY_BYTES..(i + 1) * KEY_BYTES].to_vec());
        let raw_tags = fixed_file::<144>(&public.join("tag-commitments.bin"))?;
        let tags = std::array::from_fn(|i| raw_tags[i * 48..(i + 1) * 48].try_into().unwrap());
        Self::authenticate(&session, &keys, &tags, trusted_roster).map_err(invalid)
    }
    pub fn digest(&self) -> &Hash {
        self.keys.roster()
    }
}

/// Single public row from an immutable fixture. Authentication of the whole board and roster is external.
pub struct BoardRecord {
    pub slot: u32,
    pub credential: [u8; 32],
    pub wire: [u8; CAST_WIDTH],
    pub journal: [u8; JOURNAL_BYTES],
}

impl BoardRecord {
    pub fn load(public: &Path, count: u32, slot: u32) -> io::Result<Self> {
        Ok(Self {
            slot,
            credential: indexed_file(&public.join("credentials.bin"), count, slot)?,
            wire: indexed_file(&public.join("board-0.bin"), count, slot)?,
            journal: fixed_file(&public.join(format!("cast-{slot}.journal")))?,
        })
    }
    pub fn bind<'r>(&self, roster: &'r CastRoster) -> Result<CastStatement<'r>, &'static str> {
        CastStatement::from_board(
            roster,
            self.slot,
            &self.credential,
            &self.wire,
            &self.journal,
        )
    }
}

/// Exact existing cast journal for an externally authenticated slot, credential and frozen row.
pub struct CastStatement<'r> {
    roster: &'r CastRoster,
    slot: u32,
    credential: [u8; 32],
    journal: [u8; JOURNAL_BYTES],
    wire_digest: Hash,
}

impl<'r> CastStatement<'r> {
    pub fn from_board(
        roster: &'r CastRoster,
        slot: u32,
        credential: &[u8; 32],
        frozen_row: &[u8],
        expected_journal: &[u8],
    ) -> Result<Self, &'static str> {
        if slot >= MAX_BALLOTS || frozen_row.len() != CAST_WIDTH {
            return Err("invalid public cast slot or wire width");
        }
        let wire_digest = rel::hash(&[frozen_row]);
        let journal = rel::cast_journal(
            &roster.session,
            roster.digest(),
            slot,
            credential,
            &wire_digest,
        );
        if journal != expected_journal {
            return Err("cast journal differs from frozen public statement");
        }
        let journal = journal
            .try_into()
            .map_err(|_| "invalid cast journal format")?;
        Ok(Self {
            roster,
            slot,
            credential: *credential,
            journal,
            wire_digest,
        })
    }
    pub fn journal(&self) -> &[u8; JOURNAL_BYTES] {
        &self.journal
    }
    pub fn wire_digest(&self) -> &Hash {
        &self.wire_digest
    }

    /// The proof caller checks the board pin against its independent source and inserts this whole
    /// digest into Fiat-Shamir. The slot registration pin covers session, count and ordered eligible credentials before casting.
    pub fn transcript_digest(&self, circuit_id: &Hash, authenticated_slots_pin: &Hash) -> Hash {
        rel::hash(&[
            b"pqmix/specialized-cast/fs-statement/v1",
            circuit_id,
            authenticated_slots_pin,
            &self.journal,
        ])
    }
}

type Field = [Bit; 9];

struct CastInputs {
    choice: [Bit; 2],
    slopes: [Field; 30],
    kem_coins: [[Byte; 32]; 6],
    nonces: [[Byte; 12]; 6],
}

pub struct CastWitness {
    choice: u8,
    slopes: [u16; 30],
    coins: [Coins; 6],
}

impl CastWitness {
    pub fn from_parts(
        choice: u8,
        slopes: [u16; 30],
        coins: [Coins; 6],
    ) -> Result<Self, &'static str> {
        if !(1..=3).contains(&choice) || slopes.iter().any(|&s| s > 256) {
            return Err("noncanonical private vote or field slope");
        }
        Ok(Self {
            choice,
            slopes,
            coins,
        })
    }

    /// Independent uniform private inputs require a fresh cryptographic random byte stream.
    pub fn sample(choice: u8, rng: &mut impl Read) -> io::Result<Self> {
        if !(1..=3).contains(&choice) {
            return Err(invalid("noncanonical vote"));
        }
        let mut slopes = [0; 30];
        for slope in &mut slopes {
            loop {
                let mut bytes = [0; 4];
                rng.read_exact(&mut bytes)?;
                let value = u32::from_le_bytes(bytes);
                // 2^32 - 1 is divisible by 257.
                if value != u32::MAX {
                    *slope = (value % 257) as u16;
                    break;
                }
            }
        }
        let mut coins = [([0; 32], [0; 12]); 6];
        for (kem, nonce) in &mut coins {
            rng.read_exact(kem)?;
            rng.read_exact(nonce)?;
        }
        Ok(Self {
            choice,
            slopes,
            coins,
        })
    }

    pub fn form_wire(
        &self,
        session: &[u8; 32],
        keys: &[Vec<u8>; 6],
    ) -> Result<Vec<u8>, &'static str> {
        let mut payload = [0; 30];
        payload[0] = self.choice;
        let keys = std::array::from_fn(|i| keys[i].as_slice());
        rel::form_cast(session, &keys, &payload, &self.slopes, &self.coins).map(|(row, _)| row)
    }

    /// Replays the exact circuit shape for the verifier's own gate engine.
    pub fn dummy() -> Self {
        Self {
            choice: 0,
            slopes: [0; 30],
            coins: [([0; 32], [0; 12]); 6],
        }
    }

    pub fn load(statement: &CastStatement<'_>, private_path: &Path) -> io::Result<Self> {
        Self::from_fixture(statement, &fixed_file::<FIXTURE_BYTES>(private_path)?).map_err(invalid)
    }

    /// Parse the published guest's private witness encoding and require its public prefix
    /// to match the authentication inputs of this statement. Use only local private witness storage.
    pub fn from_fixture(statement: &CastStatement<'_>, bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != FIXTURE_BYTES {
            return Err("incorrect cast witness length");
        }
        let mut r = bytes;
        fn take<'a, const N: usize>(r: &mut &'a [u8]) -> Result<&'a [u8; N], &'static str> {
            let (value, rest) = r
                .split_at_checked(N)
                .ok_or("truncated cast witness field")?;
            *r = rest;
            value
                .try_into()
                .map_err(|_| "incorrect cast witness field length")
        }
        if take::<8>(&mut r)? != rel::WITNESS_HEADER
            || take::<1>(&mut r)? != b"C"
            || take::<32>(&mut r)? != &statement.roster.session
        {
            return Err("incorrect cast witness domain or session");
        }
        for id in &statement.roster.ids {
            if &rel::hash(&[take::<KEY_BYTES>(&mut r)?]) != id {
                return Err("witness recipient differs from registered key");
            }
        }
        for tag in &statement.roster.tag_commitments {
            if take::<48>(&mut r)? != tag {
                return Err("witness mixer commitment differs from registered value");
            }
        }
        if u32::from_be_bytes(*take(&mut r)?) != statement.slot
            || take::<32>(&mut r)? != &statement.credential
        {
            return Err("incorrect witness slot or credential");
        }
        let label = *take::<30>(&mut r)?;
        if label[1..].iter().any(|&v| v != 0) {
            return Err("noncanonical ballot padding");
        }
        let mut slopes = [0; 30];
        for value in &mut slopes {
            *value = u16::from_le_bytes(*take(&mut r)?);
        }
        let mut coins = [([0; 32], [0; 12]); 6];
        for pair in &mut coins {
            *pair = (*take(&mut r)?, *take(&mut r)?);
        }
        if !r.is_empty() {
            return Err("trailing cast witness bytes");
        }
        Self::from_parts(label[0], slopes, coins)
    }

    fn allocate(&self, c: &mut Circuit) -> CastInputs {
        let choice = std::array::from_fn(|i| c.input((self.choice >> i) & 1 != 0));
        let slopes = self
            .slopes
            .map(|s| std::array::from_fn(|i| c.input((s >> i) & 1 != 0)));
        let kem_coins = self.coins.map(|(kem, _)| kem.map(|b| c.input_byte(b)));
        let nonces = self.coins.map(|(_, nonce)| nonce.map(|b| c.input_byte(b)));
        CastInputs {
            choice,
            slopes,
            kem_coins,
            nonces,
        }
    }
}

fn or(c: &mut Circuit, a: Bit, b: Bit) -> Bit {
    let either = c.xor(a, b);
    let both = c.and(a, b);
    c.xor(either, both)
}

fn low_nonzero(c: &mut Circuit, word: &Field) -> Bit {
    word[..8]
        .iter()
        .copied()
        .fold(c.constant(false), |any, b| or(c, any, b))
}

/// Add two canonical residues modulo 257 using nine-bit operands and one carry bit.
fn field_add(c: &mut Circuit, a: &Field, b: &Field) -> Field {
    let mut carry = c.constant(false);
    let mut sum = [carry; 9];
    for i in 0..9 {
        let propagate = c.xor(a[i], b[i]);
        sum[i] = c.xor(propagate, carry);
        let generated = c.and(a[i], b[i]);
        let propagated = c.and(propagate, carry);
        carry = c.xor(generated, propagated);
    }
    let low = low_nonzero(c, &sum);
    let above = c.and(sum[8], low);
    let reduce = or(c, carry, above);
    // Subtract 257 once when needed. A carry at bit 9 represents precisely 512.
    let mut borrow = reduce;
    let mut result = [c.constant(false); 9];
    for i in 0..8 {
        result[i] = c.xor(sum[i], borrow);
        let zero = c.not(sum[i]);
        borrow = c.and(borrow, zero);
    }
    let keep_high = c.not(reduce);
    result[8] = c.and(sum[8], keep_high);
    result
}

fn share_vote(c: &mut Circuit, choice: [Bit; 2], slopes: &[Field; 30]) -> ([Vec<Byte>; 3], Bit) {
    let zero = c.constant(false);
    let mut valid = or(c, choice[0], choice[1]);
    let mut shares: [Vec<Byte>; 3] = std::array::from_fn(|_| Vec::with_capacity(60));
    for (index, slope) in slopes.iter().enumerate() {
        let any_low = low_nonzero(c, slope);
        let invalid = c.and(slope[8], any_low);
        let canonical = c.not(invalid);
        valid = c.and(valid, canonical);
        let mut field = *slope;
        if index == 0 {
            let mut label = [zero; 9];
            label[..2].copy_from_slice(&choice);
            field = field_add(c, &label, slope);
        }
        for (j, out) in shares.iter_mut().enumerate() {
            if j != 0 {
                field = field_add(c, &field, slope);
            }
            out.push(field[..8].try_into().unwrap());
            let mut high = [zero; 8];
            high[0] = field[8];
            out.push(high);
        }
    }
    (shares, valid)
}

fn seal(
    c: &mut Circuit,
    roster: &CastRoster,
    inputs: &CastInputs,
    role: usize,
    plaintext: &[Byte],
) -> Vec<Byte> {
    let (kem_ct, ss) = encaps(c, &roster.keys.recipients()[role], &inputs.kem_coins[role]);
    assert_eq!(kem_ct.len(), KEY_BYTES);
    let prefix = context_prefix(&roster.session, &roster.ids[role], role).expect("known recipient");
    let mut context_input = c.bytes(&prefix);
    context_input.extend_from_slice(&kem_ct);
    let context = sha384(c, &context_input);
    let salt = c.bytes(&roster.session);
    let prk = hkdf_extract_sha384(c, &salt, &ss);
    let mut info = c.bytes(b"pqmix/committed-envelope/v1/derive/");
    info.extend_from_slice(&context);
    let opening = hkdf_expand_sha384(c, &prk, &info, 64);
    let mut commit_input = c.bytes(b"pqmix/committed-envelope/v1/commit");
    commit_input.extend_from_slice(&context);
    commit_input.extend_from_slice(&opening);
    let commitment = sha384(c, &commit_input);
    let key = opening[..32].try_into().expect("fixed AES-256 key width");
    let nonce = &inputs.nonces[role];
    let (ciphertext, tag) = aes256_gcm_encrypt(c, key, nonce, &context, plaintext);
    let mut sealed = Vec::with_capacity(OVERHEAD + plaintext.len());
    sealed.extend_from_slice(&kem_ct);
    sealed.extend_from_slice(&commitment);
    sealed.extend_from_slice(nonce);
    sealed.extend_from_slice(&ciphertext);
    sealed.extend_from_slice(&tag);
    sealed
}

pub struct CastOutputs {
    pub wire: Vec<Byte>,
    pub digest: [Byte; 48],
    pub valid: Bit,
    /// This single proof output must equal one. It includes all 384 bits of the frozen wire digest.
    pub accept: Bit,
}

/// Only the voter witness is private. The clear-evaluation, prover and verifier share this exact
/// gate sequence. Its public constants come from the registered keys and the checked journal.
pub fn build_cast(
    c: &mut Circuit,
    statement: &CastStatement<'_>,
    witness: &CastWitness,
) -> CastOutputs {
    let inputs = witness.allocate(c);
    let (shares, valid) = share_vote(c, inputs.choice, &inputs.slopes);
    let mut wire = Vec::with_capacity(3 * (OVERHEAD + 60));
    for (trustee, share) in shares.iter().enumerate() {
        wire.extend(seal(c, statement.roster, &inputs, 3 + trustee, share));
    }
    for mixer in (0..3).rev() {
        wire = seal(c, statement.roster, &inputs, mixer, &wire);
    }
    assert_eq!(wire.len(), CAST_WIDTH);
    let digest = sha384(c, &wire);
    let mut accept = valid;
    for (byte, &expected) in digest.iter().zip(&statement.wire_digest) {
        for (i, &wire_bit) in byte.iter().enumerate() {
            let equal = if (expected >> i) & 1 == 0 {
                c.not(wire_bit)
            } else {
                wire_bit
            };
            accept = c.and(accept, equal);
        }
    }
    CastOutputs {
        wire,
        digest,
        valid,
        accept,
    }
}

/// The eligible credential list is fixed by the election registration authority before casting.
pub struct RegisteredSlots {
    session: [u8; 32],
    ordered: Vec<[u8; 32]>,
    pin: Hash,
}

impl RegisteredSlots {
    pub fn authenticate(
        session: &[u8; 32],
        ordered: &[[u8; 32]],
        expected: &Hash,
    ) -> Result<Self, &'static str> {
        let count =
            u32::try_from(ordered.len()).map_err(|_| "invalid number of registered slots")?;
        if !(1..=MAX_BALLOTS).contains(&count) {
            return Err("invalid number of registered slots");
        }
        let mut unique = std::collections::HashSet::with_capacity(ordered.len());
        if ordered.iter().any(|credential| !unique.insert(credential)) {
            return Err("duplicate registered credential");
        }
        let pin = rel::hash(&[
            b"pqmix/board/v1/credentials",
            session,
            &count.to_be_bytes(),
            ordered.as_flattened(),
        ]);
        if &pin != expected {
            return Err("eligible credentials differ from registered pin");
        }
        Ok(Self {
            session: *session,
            ordered: ordered.to_vec(),
            pin,
        })
    }
    pub fn load(
        public: &Path,
        count: u32,
        session: &[u8; 32],
        expected: &Hash,
    ) -> io::Result<Self> {
        if !(1..=MAX_BALLOTS).contains(&count) {
            return Err(invalid("invalid number of registered slots"));
        }
        let mut file = File::open(public.join("credentials.bin"))?;
        let mut ordered = vec![[0; 32]; count as usize];
        file.read_exact(ordered.as_flattened_mut())?;
        if file.read(&mut [0])? != 0 {
            return Err(invalid("trailing registered credential bytes"));
        }
        Self::authenticate(session, &ordered, expected).map_err(invalid)
    }
}

impl CastStatement<'_> {
    /// Verify the particular slot and credential against the precast registration before
    /// computing the statement supplied to the proving or verification backend.
    pub fn registered_digest(
        &self,
        circuit_id: &Hash,
        registry: &RegisteredSlots,
    ) -> Result<Hash, &'static str> {
        if self.roster.session != registry.session
            || registry.ordered.get(self.slot as usize) != Some(&self.credential)
        {
            return Err("cast slot and credential differ from registered election");
        }
        Ok(self.transcript_digest(circuit_id, &registry.pin))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{kem::KeyExport, DecapsulationKey1024, Seed};
    use std::io::Cursor;

    fn test_roster() -> ([u8; 32], [Vec<u8>; 6], [Hash; 3], Hash) {
        let session = [17; 32];
        let keys: [Vec<u8>; 6] = std::array::from_fn(|role| {
            let seed = std::array::from_fn(|i| (role as u8).wrapping_mul(41).wrapping_add(i as u8));
            DecapsulationKey1024::from_seed(Seed::from(seed))
                .encapsulation_key()
                .to_bytes()
                .to_vec()
        });
        let tags = std::array::from_fn(|i| rel::hash(&[b"synthetic public tag", &[i as u8]]));
        let ids = std::array::from_fn(|i| rel::hash(&[&keys[i]]));
        let pin = rel::roster_digest(&session, &ids, &tags);
        (session, keys, tags, pin)
    }

    fn slots_pin(session: &[u8; 32], entries: &[[u8; 32]]) -> Hash {
        rel::hash(&[
            b"pqmix/board/v1/credentials",
            session,
            &(entries.len() as u32).to_be_bytes(),
            entries.as_flattened(),
        ])
    }

    #[test]
    fn registration_and_every_journal_field_are_pinned() {
        let (session, keys, tags, pin) = test_roster();
        assert!(CastRoster::authenticate(&session, &keys, &tags, &[0; 48]).is_err());
        let roster = CastRoster::authenticate(&session, &keys, &tags, &pin).unwrap();
        let credentials = [[8; 32], [9; 32]];
        let wire = vec![33; CAST_WIDTH];
        let digest = rel::hash(&[&wire]);
        let journal = rel::cast_journal(&session, &pin, 1, &credentials[1], &digest);
        let slots = RegisteredSlots::authenticate(
            &session,
            &credentials,
            &slots_pin(&session, &credentials),
        )
        .unwrap();
        assert!(RegisteredSlots::authenticate(&session, &credentials, &[0; 48]).is_err());
        let duplicate = [credentials[0], credentials[0]];
        assert!(RegisteredSlots::authenticate(
            &session,
            &duplicate,
            &slots_pin(&session, &duplicate)
        )
        .is_err());
        let statement =
            CastStatement::from_board(&roster, 1, &credentials[1], &wire, &journal).unwrap();
        let fs = statement.registered_digest(&[1; 48], &slots).unwrap();
        assert_ne!(fs, statement.registered_digest(&[2; 48], &slots).unwrap());
        let other_creds = [[40; 32], credentials[1]];
        let other_slots = RegisteredSlots::authenticate(
            &session,
            &other_creds,
            &slots_pin(&session, &other_creds),
        )
        .unwrap();
        assert_ne!(
            fs,
            statement.registered_digest(&[1; 48], &other_slots).unwrap()
        );
        let wrong = rel::cast_journal(&session, &pin, 1, &credentials[0], &digest);
        assert!(
            CastStatement::from_board(&roster, 1, &credentials[0], &wire, &wrong)
                .unwrap()
                .registered_digest(&[1; 48], &slots)
                .is_err()
        );
        for i in [0, 8, 9, 41, 89, 93, 125, 172] {
            let mut changed = journal.clone();
            changed[i] ^= 1;
            assert!(
                CastStatement::from_board(&roster, 1, &credentials[1], &wire, &changed).is_err()
            );
        }
        assert!(CastStatement::from_board(
            &roster,
            1,
            &credentials[1],
            &wire[..CAST_WIDTH - 1],
            &journal
        )
        .is_err());
    }

    #[test]
    fn field_add_matches_all_canonical_pairs() {
        let mut c = Circuit::new();
        for a in 0u16..=256 {
            for b in 0u16..=256 {
                let x = std::array::from_fn(|i| c.input((a >> i) & 1 != 0));
                let y = std::array::from_fn(|i| c.input((b >> i) & 1 != 0));
                let z = field_add(&mut c, &x, &y);
                let result = z
                    .iter()
                    .enumerate()
                    .fold(0u16, |s, (i, bit)| s | (u16::from(c.observe(*bit)) << i));
                assert_eq!(result, (a + b) % 257);
            }
        }
    }

    #[test]
    fn all_choices_all_slopes_and_degree_one_shares() {
        for choice in 0..=3 {
            for first in 0..=511u16 {
                let mut c = Circuit::new();
                let vote = std::array::from_fn(|i| c.input((choice >> i) & 1 != 0));
                let slopes = std::array::from_fn(|i| {
                    let n = if i == 0 { first } else { (i as u16 * 53) % 257 };
                    std::array::from_fn(|j| c.input((n >> j) & 1 != 0))
                });
                let (shares, valid) = share_vote(&mut c, vote, &slopes);
                assert_eq!(c.observe(valid), choice > 0 && first <= 256);
                if first <= 256 {
                    for (j, packed) in shares.iter().enumerate() {
                        for (i, word) in packed.chunks_exact(2).enumerate() {
                            let label = if i == 0 { choice } else { 0 };
                            let slope = if i == 0 { first } else { (i as u16 * 53) % 257 };
                            assert_eq!(
                                u16::from_le_bytes([
                                    c.reveal_byte(word[0]),
                                    c.reveal_byte(word[1])
                                ]),
                                (label + (j as u16 + 1) * slope) % 257
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn honest_witness_sampler_retries_rejected_word() {
        let mut bytes = u32::MAX.to_le_bytes().to_vec();
        bytes.extend_from_slice(&256u32.to_le_bytes());
        bytes.extend_from_slice(&[0; 29 * 4 + 6 * (32 + 12)]);
        let mut cursor = Cursor::new(bytes.as_slice());
        let w = CastWitness::sample(3, &mut cursor).unwrap();
        assert_eq!(w.slopes[0], 256);
        assert_eq!(w.slopes[1..], [0; 29]);
        assert_eq!(cursor.position() as usize, bytes.len());
        assert!(CastWitness::sample(0, &mut Cursor::new([])).is_err());
        assert!(CastWitness::sample(1, &mut Cursor::new([])).is_err());
    }

    fn clear_match(
        statement: &CastStatement<'_>,
        witness: &CastWitness,
        expected: &[u8],
    ) -> crate::circuit::Counts {
        let mut c = Circuit::new();
        let result = build_cast(&mut c, statement, witness);
        assert!(c.observe(result.valid));
        assert!(c.observe(result.accept));
        let recovered: Vec<u8> = result.wire.into_iter().map(|b| c.reveal_byte(b)).collect();
        assert_eq!(recovered.len(), 10_044);
        assert!(
            recovered == expected,
            "compiled ballot differs from native Rust wire"
        );
        assert_eq!(
            result.digest.map(|b| c.reveal_byte(b)),
            *statement.wire_digest()
        );
        assert_eq!(c.counts().inputs, INPUT_BITS as u64);
        c.counts()
    }

    #[test]
    fn all_six_encapsulations_and_wire_match_native_rust() {
        let (session, keys, tags, pin) = test_roster();
        let roster = CastRoster::authenticate(&session, &keys, &tags, &pin).unwrap();
        let slopes = std::array::from_fn(|i| [256, 0, 1, 85, 129][i % 5]);
        let coins = std::array::from_fn(|r| {
            (
                std::array::from_fn(|i| (r * 31 + i * 3) as u8),
                std::array::from_fn(|i| (r * 19 + i * 17) as u8),
            )
        });
        let witness = CastWitness::from_parts(3, slopes, coins).unwrap();
        let wire = witness.form_wire(&session, &keys).unwrap();
        let credential = [37; 32];
        let journal = rel::cast_journal(&session, &pin, 0, &credential, &rel::hash(&[&wire]));
        let stmt = CastStatement::from_board(&roster, 0, &credential, &wire, &journal).unwrap();
        let positive_shape = clear_match(&stmt, &witness, &wire);
        // A different valid private vote cannot satisfy this same public ciphertext digest.
        let other = CastWitness::from_parts(1, slopes, coins).unwrap();
        let mut c = Circuit::new();
        let mismatch = build_cast(&mut c, &stmt, &other);
        assert!(c.observe(mismatch.valid));
        assert!(!c.observe(mismatch.accept));
        assert_eq!(positive_shape, c.counts());
    }

    /// Run explicitly against a fresh isolated prior-format fixture:
    /// PQMIX_CAST_FIXTURE=/absolute/fixture cargo test --release --lib existing_guest_fixture -- --ignored --nocapture
    #[test]
    #[ignore = "requires a locally generated fixture directory with private synthetic cast witnesses"]
    fn existing_guest_fixture() {
        let fixture = std::env::var_os("PQMIX_CAST_FIXTURE").expect("set PQMIX_CAST_FIXTURE");
        let dir = Path::new(&fixture);
        let public = dir.join("public");
        let journal = fixed_file::<JOURNAL_BYTES>(&public.join("cast-0.journal")).unwrap();
        // Replaying an isolated fixture checks encoding. Its self-reported pins confer no election authority.
        let inner_pin: Hash = journal[41..89].try_into().unwrap();
        let roster = CastRoster::load(&public, &inner_pin).unwrap();
        let size = std::fs::metadata(public.join("board-0.bin")).unwrap().len();
        let count = (size / CAST_WIDTH as u64) as u32;
        let record = BoardRecord::load(&public, count, 0).unwrap();
        let statement = record.bind(&roster).unwrap();
        let encoded = fixed_file::<FIXTURE_BYTES>(&dir.join("private/cast-0.witness")).unwrap();
        assert!(rel::evaluate(&encoded).unwrap() == statement.journal());
        let witness = CastWitness::from_fixture(&statement, &encoded).unwrap();
        let gates = clear_match(&statement, &witness, &record.wire);
        println!("synthetic fixture match: cast_bytes={CAST_WIDTH} journal_bytes={JOURNAL_BYTES} inputs={} ands={} xors={} nots={}", gates.inputs, gates.ands, gates.xors, gates.nots);
        for index in [0, 8, 9, 41, 9_449, 9_593, 9_597, 9_630] {
            let mut other = encoded;
            other[index] ^= 1;
            assert!(
                CastWitness::from_fixture(&statement, &other).is_err(),
                "changed field at byte {index}"
            );
        }
        assert!(CastWitness::from_fixture(&statement, &encoded[..encoded.len() - 1]).is_err());
    }
}
