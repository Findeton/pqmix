use crate::{hash, Hash, Result, KEY_BYTES};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use alloc::vec::Vec;
use hkdf::Hkdf;
use ml_kem::{EncapsulationKey1024, B32};
use sha2::{Digest, Sha384};

const DOMAINS: [&[u8]; 6] = [
    b"pqmix-research-envelope-v1/mlkem1024/mixer/0",
    b"pqmix-research-envelope-v1/mlkem1024/mixer/1",
    b"pqmix-research-envelope-v1/mlkem1024/mixer/2",
    b"pqmix-research-envelope-v1/mlkem1024/trustee/0",
    b"pqmix-research-envelope-v1/mlkem1024/trustee/1",
    b"pqmix-research-envelope-v1/mlkem1024/trustee/2",
];
pub const OVERHEAD: usize = 1_568 + 48 + 12 + 16;
pub const CAST_WIDTH: usize = 6 * OVERHEAD + 3 * 60;
pub type Opening = [u8; 64];
pub type Coins = ([u8; 32], [u8; 12]);

fn context(session: &[u8; 32], id: &Hash, role: usize, kem: &[u8]) -> Result<Hash> {
    let domain = *DOMAINS.get(role).ok_or("invalid recipient")?;
    let mut h = Sha384::new();
    h.update(b"pqmix/committed-envelope/v1/context");
    for v in [session.as_slice(), domain, id.as_slice(), kem] {
        h.update((v.len() as u32).to_be_bytes());
        h.update(v);
    }
    Ok(h.finalize().into())
}

fn commitment(ctx: &Hash, opening: &Opening) -> Hash {
    hash(&[b"pqmix/committed-envelope/v1/commit", ctx, opening])
}

fn seal(
    session: &[u8; 32],
    pk: &[u8],
    id: &Hash,
    role: usize,
    coins: &Coins,
    msg: &[u8],
) -> Result<(Vec<u8>, Opening)> {
    let ek = EncapsulationKey1024::new(pk.try_into().map_err(|_| "invalid ML-KEM key length")?)
        .map_err(|_| "invalid ML-KEM key encoding")?;
    let (kem, ss) = ek.encapsulate_deterministic(&B32::from(coins.0));
    let ctx = context(session, id, role, &kem)?;
    let mut opening = [0; 64];
    Hkdf::<Sha384>::new(Some(session), &ss)
        .expand_multi_info(
            &[b"pqmix/committed-envelope/v1/derive/", &ctx],
            &mut opening,
        )
        .map_err(|_| "HKDF length")?;
    let aes = Aes256Gcm::new_from_slice(&opening[..32]).map_err(|_| "AES key length")?;
    let sealed = aes
        .encrypt(Nonce::from_slice(&coins.1), Payload { msg, aad: &ctx })
        .map_err(|_| "AES-GCM encryption")?;
    let mut row = Vec::with_capacity(msg.len() + OVERHEAD);
    row.extend_from_slice(&kem);
    row.extend_from_slice(&commitment(&ctx, &opening));
    row.extend_from_slice(&coins.1);
    row.extend_from_slice(&sealed);
    Ok((row, opening))
}

pub fn open_record(
    session: &[u8; 32],
    id: &Hash,
    role: usize,
    row: &[u8],
    opening: &Opening,
) -> Result<Vec<u8>> {
    if row.len() < OVERHEAD {
        return Err("short committed envelope");
    }
    let ctx = context(session, id, role, &row[..KEY_BYTES])?;
    if commitment(&ctx, opening) != row[KEY_BYTES..KEY_BYTES + 48] {
        return Err("wrong opening commitment");
    }
    let nonce = Nonce::from_slice(&row[KEY_BYTES + 48..KEY_BYTES + 60]);
    Aes256Gcm::new_from_slice(&opening[..32])
        .map_err(|_| "AES key length")?
        .decrypt(
            nonce,
            Payload {
                msg: &row[KEY_BYTES + 60..],
                aad: &ctx,
            },
        )
        .map_err(|_| "invalid authenticated record")
}

pub fn form_cast(
    session: &[u8; 32],
    keys: &[&[u8]; 6],
    payload: &[u8; 30],
    slopes: &[u16; 30],
    coins: &[Coins; 6],
) -> Result<(Vec<u8>, [Opening; 6])> {
    if !(1..=3).contains(&payload[0]) || payload[1..].iter().any(|&b| b != 0) {
        return Err("noncanonical vote");
    }
    if slopes.iter().any(|&a| a > 256) {
        return Err("noncanonical sharing slope");
    }
    let ids = keys.map(|pk| hash(&[pk]));
    let mut openings = [[0; 64]; 6];
    let mut row = Vec::with_capacity(3 * (60 + OVERHEAD));
    for j in 0..3 {
        let mut share = [0; 60];
        for (idx, out) in share.chunks_exact_mut(2).enumerate() {
            let value = (u32::from(payload[idx]) + (j as u32 + 1) * u32::from(slopes[idx])) % 257;
            out.copy_from_slice(&(value as u16).to_le_bytes());
        }
        let role = 3 + j;
        let (envelope, opening) =
            seal(session, keys[role], &ids[role], role, &coins[role], &share)?;
        row.extend_from_slice(&envelope);
        openings[role] = opening;
    }
    for role in (0..3).rev() {
        let (next, opening) = seal(session, keys[role], &ids[role], role, &coins[role], &row)?;
        row = next;
        openings[role] = opening;
    }
    Ok((row, openings))
}

#[cfg(feature = "host-opening")]
/// Derive a recipient's committed AES key and blinding value from its decapsulated secret.
pub fn derive_opening(
    session: &[u8; 32],
    id: &Hash,
    role: usize,
    kem_header: &[u8],
    shared_secret: &[u8],
) -> Result<Opening> {
    if kem_header.len() != KEY_BYTES || shared_secret.len() != 32 {
        return Err("invalid ML-KEM-1024 input length");
    }
    let ctx = context(session, id, role, kem_header)?;
    let mut opening = [0; 64];
    Hkdf::<Sha384>::new(Some(session), shared_secret)
        .expand_multi_info(
            &[b"pqmix/committed-envelope/v1/derive/", &ctx],
            &mut opening,
        )
        .map_err(|_| "HKDF length")?;
    Ok(opening)
}
