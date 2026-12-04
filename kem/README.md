# Rust ML-KEM transport and terminal opening

`pqmix-kem` implements the paper's ML-KEM-1024 envelope on a Unix host with Rust 1.96.0. The `demo` command measures the native transport for synthetic ballots. The public proof-bearing election is a separate entry point with authenticated cast and mixer checks. [Complete election](../proof/election/README.md)

```sh
./run.sh kem demo -n 8 -kem mlkem1024 -quorum 12 -out example.pqmx
./run.sh kem verify -in example.pqmx -root "$AUTHENTICATED_TERMINAL_ROOT"
./run.sh kem verify -in testdata/terminal-mlkem1024-n1.pqmx -root "$(cat testdata/terminal-mlkem1024-n1.root)"
```

The demo reads `/dev/urandom` and assumes the Unix kernel has already seeded its random generator. On Linux that initialization matters at very early boot. The demo generates six separate ML-KEM-1024 key pairs, three for mixers and three for holders of F257 shares. Each cast uses six independently sampled 32-byte KEM inputs and six fresh 12-byte AES-GCM nonces. Each of the 30 sharing slopes is exactly uniform in F257 by rejection sampling. Each mixer checks the entire input for duplicate outer KEM headers, samples an unbiased Fisher–Yates permutation, rereads each private record, checks its saved SHA-384 digest and decapsulates it. Terminal trustee headers are outside the mixer's uniqueness rule. Disk access order and all role secrets are private in this local experiment.

After casting the demo drops the unavailable trustee's decapsulation key. Any two selected trustees can recover the label. Each uses their own ML-KEM decapsulation key on their share's ciphertext. Holders 1, 2 and 3 are distinct recipients in a fixed ordered roster. The two published 64-byte openings show that those values are consistent with the selected encrypted shares. A sender also knows its envelope openings. Establishing which trustees authorized a release and whether they consented requires separately authenticated messages from them. The terminal root binds the election salt, all six public-key digests, the chosen pair and all three encrypted shares for every ordered row. An election must authenticate that root before releasing openings. The single-process demo prints its own root after release, so replaying it checks local consistency. The keyless observer shares the Rust envelope decoder with the producer.

The public ML-KEM archive uses a 335-byte header and `5,112 + 128` bytes per row. It accepts 1 through 100,000 ballots, requires EOF after the last row, and publishes only the two designated final openings per row. The field decoder rejects out-of-range elements and reconstructed labels outside the three canonical 30-byte ballots. Fresh verification reports counts after both the ordered board pin and all selected openings check. Optional FrodoKEM and HQC results belong to the historical experiments. This package accepts only suite ID 1 for ML-KEM-1024. [Fixed wire vector](../testdata/README.md)

## Library

All functions return `std::io::Result`. Trustee indices in the wire quorum are 1 through 3. Callback row and trustee indices are zero-based.

- `TerminalHeader::new(count, quorum, session, key_ids)`, `read` and `write` implement the fixed framing. Public key IDs are SHA-384 of serialized keys, mixers first.
- `freeze_terminal(&header, ciphertext_reader)` computes the digest to send to the board authority.
- `write_terminal(&header, &authenticated_root, seekable_board, private_staging_writer, callback)` checks the complete ciphertext board before any callback. On the second pass it rechecks each row's position-bound digest. The callback receives its row index, the selected trustee index and the actual encrypted share. Its 64-byte result must open the published per-envelope commitment and AEAD.
- `publish_new(&path, writer)` syncs a completed temporary regular file and publishes it without overwriting an existing destination. The archive stays owner-only (Unix mode 0600 on the test host). The file is synced before publication. The parent directory is not synced, so persistence of its new directory entry across a crash is outside the guarantee. An interrupted process can leave an owner-only staging file. Use this wrapper for visible final archives.
- `verify_terminal(archive_reader, &authenticated_root)` consumes public inputs only. `recipient_opening` and `open_recipient` use actual ML-KEM decapsulation to obtain the opening or plaintext for a private role.
- `SyntheticTransport::new(&mut rng)`, `write_cast` and `mix` generate synthetic boards for local measurement. The struct provides the public session and six serialized public keys.

## Reproduce the tests and timings

Build from a separate directory so the historical Rust mixnet's Cargo vendor settings do not intercept the new pinned crates. The first build can fetch the checksummed versions in the lockfile. All cryptography in the runtime is Rust code.

```sh
repo=$(pwd -P)
work=$(mktemp -d)
cd "$work"
export CARGO_TARGET_DIR="$work/target"
cargo +1.96.0 test --release --locked --manifest-path "$repo/kem/Cargo.toml"
cargo +1.96.0 build --release --locked --bins --manifest-path "$repo/kem/Cargo.toml"
target/release/pqmix-kem-bench target/release/pqmix-kem measurements 1000 100000
```

The Rust measurement driver invokes the platform time utility on the already built binary. Each size runs a fresh `demo` and a separate `verify` process on the produced archive. It checks the complete expected counts, file size, producer-issued replay pin and verification scope. It stores public JSON measurements and removes the temporary test files. Use disk-backed scratch space with room for the two largest working boards. A 100,000-ballot ML-KEM run needs 1,844,400,000 bytes at its largest pair of stages. Linux needs GNU `/usr/bin/time`. The full board, receipts, and prover are measured separately.
