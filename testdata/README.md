# Three-ballot interoperability vector

This is the canonical public PPATS v1 archive for three synthetic votes (1, 2, 3). Its deterministic public coins make the fixture reproducible. Real ballots require private random coins.

- Archive size is 8,273 bytes. SHA-256 is `e2f9c26cddd8123cb644febd510cf31ebc27d71b3f4d3afc639c06d73378c2e8`.
- Frozen-input pin is `689078b19effddd61d99107b0f36aafc53cde2711112bab35969f7aed64cf1c064f76169826f09b4b9169fac22690b313d0d9c40626057b2c8f51bb3588e3cdd`.
- Final-publication pin is `fc4a2a525cb77ad2ef0c17d5117c778a9f8d9a36149d72ce641561cb5e0a67bd0296463ed435d173cb01ea3a710cf20db833aeaaf3f97ad3517ee022e20798ed`.
- The public verifier reports `verified tally=[1, 1, 1]`.

Compute the tape by SHAKE256-expanding the ASCII bytes `pqmix-ppat public three-ballot fixture v1`, without a trailing newline. The producer consumes only its required prefix. The vector was created with 65,536 available bytes. The original producer at commit `5f9a781408c5` consumed its coins in a different order from the proof-schedule hardening. The current public verifier accepts its bytes. To reproduce the original vector byte for byte, use that producer with OpenSSL 3. Compare against the fixture in this checkout.

```sh
cargo build --locked --release
printf '%s' 'pqmix-ppat public three-ballot fixture v1' | openssl dgst -shake256 -xoflen 65536 -binary | ./target/release/pqmix-ppat demo-tape 3 regenerated.ppat
sha256sum regenerated.ppat
```

The operator independently checked both pins using Python's standard-library BLAKE2b, the published framing and the actual bytes. The Rust CLI test checks this stored archive and the literal pins in a fresh verifier process.


## Independent check of the public generator

In a temporary Rust package on felix4 the operator enabled `experimental`, `groups` and `alloc` on `bls12_381 = 0.9.2` and used `sha2 = 0.10.9`. This exercised the full hash-to-curve algorithm on the empty message. The 96-byte compressed output matched the branch's fixed J byte for byte. The normal test suite also checks the two y-coordinate limbs from the RFC. The temporary dependencies are absent from the project's lock file. [RFC 9380 J.10.1](https://www.rfc-editor.org/rfc/rfc9380.html#appendix-J.10.1)

```rust
use bls12_381::{G2Affine, G2Projective, hash_to_curve::{ExpandMsgXmd, HashToCurve}};
use sha2::Sha256;

let domain = b"QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_";
let point = <G2Projective as HashToCurve<ExpandMsgXmd<Sha256>>>
    ::hash_to_curve([b"".as_slice()], domain);
let compressed = G2Affine::from(point).to_compressed();
```

## Hash commitment vector

The independent vector for the separate experimental commitment uses election bytes 0 through 31, slot `0x01020304` in little-endian order and opening bytes 0 through 111. The following command reproduces the 64-byte expected value in the Rust test using Python's standard library.

```sh
python3 -c 'from hashlib import blake2b; print(blake2b(bytes(range(32)) + bytes([4, 3, 2, 1]) + bytes(range(112)), digest_size=64, person=b"pqmix-hiding-v1").hexdigest())'
```
