//! Boolean gadgets for pqmix's existing byte-oriented cryptographic formats.
//! The bit at index zero of every byte is its least significant bit.
mod aes;
mod keccak;
mod sha2;

pub use aes::{aes256_gcm_decrypt_detached, aes256_gcm_encrypt, aes256_gcm_open};
pub use keccak::{sha3_256, sha3_512, shake128, shake256};
pub use sha2::{hkdf_expand_sha384, hkdf_extract_sha384, hmac_sha384, sha384};

#[cfg(test)]
mod tests;
