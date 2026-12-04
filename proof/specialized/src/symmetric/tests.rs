use super::*;
use crate::circuit::{Byte, Circuit};

fn secret(c: &mut Circuit, values: &[u8]) -> Vec<Byte> {
    values.iter().map(|&v| c.input_byte(v)).collect()
}
fn clear(c: &Circuit, bytes: &[Byte]) -> Vec<u8> {
    bytes.iter().map(|&b| c.reveal_byte(b)).collect()
}
fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

#[test]
fn fips_202_empty_message_known_answers() {
    let mut c = Circuit::new();
    let s256 = sha3_256(&mut c, &[]);
    let s512 = sha3_512(&mut c, &[]);
    let x128 = shake128(&mut c, &[], 32);
    let x256 = shake256(&mut c, &[], 64);
    assert_eq!(
        hex::encode(clear(&c, &s256)),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    assert_eq!(
        hex::encode(clear(&c, &s512)),
        concat!(
            "a69f73cca23a9ac5c8b567dc185a756e",
            "97c982164fe25859e0d1dcc1475c80a6",
            "15b2123af1f5f94c11e3e9402c3ac558",
            "f500199d95b6d3e301758586281dcd26"
        )
    );
    assert_eq!(
        hex::encode(clear(&c, &x128)),
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
    );
    assert_eq!(
        hex::encode(clear(&c, &x256)),
        concat!(
            "46b9dd2b0ba88d13233b3feb743eeb24",
            "3fcd52ea62b81b82b50c27646ed5762f",
            "d75dc4ddd8c0f200cb05019d67b592f6",
            "fc821c49479ab48640292eacb3b7c4be"
        )
    );
    assert_eq!(c.counts().ands, 0);
}
#[test]
fn private_keccak_rate_boundaries_and_second_squeeze() {
    use ::sha3::digest::{ExtendableOutput, Update, XofReader};
    use ::sha3::{Digest, Sha3_256, Sha3_512, Shake128, Shake256};
    for n in [1, 71, 72, 73, 135, 136, 137, 167, 168, 169, 272] {
        let input: Vec<u8> = (0..n).map(|i| (19 * i + 7) as u8).collect();
        let mut c = Circuit::new();
        let wires = secret(&mut c, &input);
        let small = sha3_256(&mut c, &wires);
        let large = sha3_512(&mut c, &wires);
        assert_eq!(clear(&c, &small), Sha3_256::digest(&input).to_vec());
        assert_eq!(clear(&c, &large), Sha3_512::digest(&input).to_vec());
        let out128 = shake128(&mut c, &wires, 172);
        let out256 = shake256(&mut c, &wires, 141);
        let mut normal128 = Shake128::default();
        normal128.update(&input);
        let mut normal256 = Shake256::default();
        normal256.update(&input);
        let mut x = [0; 172];
        normal128.finalize_xof().read(&mut x);
        let mut y = [0; 141];
        normal256.finalize_xof().read(&mut y);
        assert_eq!(clear(&c, &out128), x);
        assert_eq!(clear(&c, &out256), y);
        assert!(c.counts().ands > 0);
    }
}
#[test]
fn private_sha384_fips_and_padding_boundaries() {
    use ::sha2::{Digest, Sha384};
    let mut c = Circuit::new();
    let abc = secret(&mut c, b"abc");
    let result = sha384(&mut c, &abc);
    assert_eq!(
        hex::encode(clear(&c, &result)),
        concat!(
            "cb00753f45a35e8bb5a03d699ac65007",
            "272c32ab0eded1631a8b605a43ff5bed",
            "8086072ba1e7cc2358baeca134c825a7"
        )
    );
    for n in [0, 1, 111, 112, 113, 127, 128, 129, 255, 256] {
        let bytes: Vec<u8> = (0..n).map(|i| (i * 13 + 4) as u8).collect();
        let wires = secret(&mut c, &bytes);
        let out = sha384(&mut c, &wires);
        assert_eq!(clear(&c, &out), Sha384::digest(&bytes).to_vec());
    }
}
#[test]
fn hmac_rfc4231_and_hkdf_sha384_differential() {
    use ::hkdf::Hkdf;
    use ::hmac::{Hmac, Mac};
    use ::sha2::Sha384;
    let mut c = Circuit::new();
    let key = secret(&mut c, &[0x0b; 20]);
    let msg = secret(&mut c, b"Hi There");
    let digest = hmac_sha384(&mut c, &key, &msg);
    assert_eq!(
        hex::encode(clear(&c, &digest)),
        concat!(
            "afd03944d84895626b0825f4ab46907f",
            "15f9dadbe4101ec682aa034c7cebc59c",
            "faea9ea9076ede7f4af152e8b2fa9cb6"
        )
    );
    let long_key = [0xaa; 131];
    let wirekey = secret(&mut c, &long_key);
    let digest = hmac_sha384(&mut c, &wirekey, &msg);
    let mut native = Hmac::<Sha384>::new_from_slice(&long_key).unwrap();
    native.update(b"Hi There");
    assert_eq!(clear(&c, &digest), native.finalize().into_bytes().to_vec());
    let ikm = [0x52; 32];
    let wire_ikm = secret(&mut c, &ikm);
    let info = b"pqmix/committed-envelope/v1/derive/test";
    let wire_info = secret(&mut c, info);
    for salt in [&[][..], &[0x3a; 32][..]] {
        let wire_salt = secret(&mut c, salt);
        let extracted = hkdf_extract_sha384(&mut c, &wire_salt, &wire_ikm);
        let (prk, native) = Hkdf::<Sha384>::extract(Some(salt), &ikm);
        assert_eq!(clear(&c, &extracted), prk.to_vec());
        for n in [0, 32, 48, 64, 97] {
            let ours = hkdf_expand_sha384(&mut c, &extracted, &wire_info, n);
            let mut expected = vec![0; n];
            native.expand(info, &mut expected).unwrap();
            assert_eq!(clear(&c, &ours), expected);
        }
    }
}
#[test]
fn nist_gcm_aes256_examples_1_and_5_and_invalid_tag() {
    // NIST AES_GCM.pdf, AES-256 examples 1 and 5, printed pages 21 and 28.
    let k = unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    let iv = unhex("cafebabefacedbaddecaf888");
    let p = unhex(concat!(
        "d9313225f88406e5a55909c5aff5269a",
        "86a7a9531534f7da2e4c303d8a318a72",
        "1c3c0c95956809532fcf0e2449a6b525",
        "b16aedf5aa0de657ba637b39"
    ));
    let aad = unhex("3ad77bb40d7a3660a89ecaf32466ef97f5d3d585");
    let expected = unhex(concat!(
        "522dc1f099567d07f47f37a32a84427d",
        "643a8cdcbfe5c0c97598a2bd2555d1aa",
        "8cb08e48590dbb3da7b08b1056828838",
        "c5f61e6393ba7a0abcc9f662"
    ));
    let mut c = Circuit::new();
    let key: [Byte; 32] = secret(&mut c, &k).try_into().unwrap();
    let nonce: [Byte; 12] = secret(&mut c, &iv).try_into().unwrap();
    let (empty, mac) = aes256_gcm_encrypt(&mut c, &key, &nonce, &[], &[]);
    assert!(empty.is_empty());
    assert_eq!(
        hex::encode(clear(&c, &mac)),
        "fd2caa16a5832e76aa132c1453eeda7e"
    );
    let text = secret(&mut c, &p);
    let associated = secret(&mut c, &aad);
    let (enc, mac) = aes256_gcm_encrypt(&mut c, &key, &nonce, &associated, &text);
    assert_eq!(clear(&c, &enc), expected);
    assert_eq!(
        hex::encode(clear(&c, &mac)),
        "e097195f4532da895fb917a5a55c6aa0"
    );
    let ciphertext = secret(&mut c, &expected);
    let correct = unhex("e097195f4532da895fb917a5a55c6aa0");
    for index in [None, Some(0), Some(15)] {
        let mut input = correct.clone();
        if let Some(i) = index {
            input[i] ^= 0x80;
        }
        let supplied: [Byte; 16] = secret(&mut c, &input).try_into().unwrap();
        let (opened, valid) =
            aes256_gcm_open(&mut c, &key, &nonce, &associated, &ciphertext, &supplied);
        assert_eq!(clear(&c, &opened), p);
        assert_eq!(c.observe(valid), index.is_none());
    }
}
#[test]
fn matches_pqmix_gcm_payload_and_context_widths() {
    use ::aes_gcm::aead::{Aead, KeyInit, Payload};
    use ::aes_gcm::{Aes256Gcm, Nonce};
    let key_bytes = [0x45; 32];
    let iv = [0x72; 12];
    let aad = [0x91; 48];
    let native = Aes256Gcm::new_from_slice(&key_bytes).unwrap();
    for n in [0, 1, 15, 16, 17, 60, 64, 257] {
        let mut c = Circuit::new();
        let data: Vec<u8> = (0..n).map(|i| (i * 11 + 93) as u8).collect();
        let key = secret(&mut c, &key_bytes).try_into().unwrap();
        let nonce = secret(&mut c, &iv).try_into().unwrap();
        let ad = secret(&mut c, &aad);
        let message = secret(&mut c, &data);
        let (enc, mac) = aes256_gcm_encrypt(&mut c, &key, &nonce, &ad, &message);
        let expected = native
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    aad: &aad,
                    msg: &data,
                },
            )
            .unwrap();
        let mut encoded = clear(&c, &enc);
        encoded.extend(clear(&c, &mac));
        assert_eq!(encoded, expected);
    }
}
