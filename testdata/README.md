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
