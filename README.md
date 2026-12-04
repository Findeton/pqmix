# pqmix everlasting-privacy research branch

A fresh Rust implementation mixes synthetic, single-choice ballots on a public commitment board and a confidential ciphertext board. Three mixers prove each routing decision. Two of three trustees open the shuffled votes. An independent reader can verify the public archive against a previously authenticated input and publication pins. The implementation runs all private roles on one machine.

The archive has an information-theoretic privacy argument for honest completed elections with independent uniform secret randomness. Its group-based live proofs and secret-board encryption require classical assumptions. A quantum-capable active participant is outside this profile. The decision after the NSA guidance, the public-data experiment and the remaining assumptions are in the [security analysis](SECURITY.md). [Design](DESIGN.md) · [Measured proof costs](PERFORMANCE.md) · [Review record](REVIEWS.md)

## Run

Use Rust 1.96.0 on Unix. The only project sources are Rust. Download locked dependencies once, then runs can be offline.

```sh
cargo build --locked --release
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo fmt --all -- --check
./target/release/pqmix-ppat demo 8 election.bin
```

Retain the two 128-character hexadecimal values printed after `pin=` and `publication=`. Set PIN and PUBLICATION to those values for verification. In an election, the verifier would receive this value from an authenticated source independent of the archive. This example uses the locally generated fixture pin.

```sh
./target/release/pqmix-ppat verify election.bin "$PIN" "$PUBLICATION"
```

The eight-ballot example returns counts `[3, 3, 2]`. The CLI permits 1–1,024 ballots. The library accepts 2–16 public choice labels. Zero is reserved for padding. The archive is published atomically to a new path after all checks succeed. A separate `demo-tape` entry point reads all the secret draws from standard input. It requires a private, fresh, independent uniform source to support the archive theorem. A short stream fails closed.

The separate [hash-based commitment experiment](SECURITY.md#hash-based-research-path-for-a-quantum-capable-election-time-adversary) takes a first step toward a post-quantum live profile. The complete runnable mixnet uses the PPATS profile.

## Implementation

- [Group operations and randomness](src/group.rs) implement PPATS using the checked BLS12-381 library, rejection sampling, an RFC 9380 generator and length-framed BLAKE2b transcripts. [Dependency provenance](DEPENDENCIES.md)
- [Proofs](src/proof.rs) share a disjunctive Schnorr implementation across public commitments and private ciphertexts. [Routing](src/routing.rs) realizes a uniformly sampled permutation with a fixed Beneš network.
- [Election](src/election.rs) verifies casts and both views of every switch before creating a value eligible for trustee opening. [Threshold opening](src/threshold.rs) checks distinct registered shares and verifies pairing openings.
- [Public archive](src/archive.rs) uses fixed-size canonical subgroup elements and lengths inferred from the authenticated header. Proofs are streamed by layer. The verifier holds the current wires and the initial public casts, bounded by the menu size. The producer also holds O(N log N) one-byte routing decisions for a single mixer. [Tests](src/tests.rs) · [CLI tests](tests/cli.rs)

The synthetic vote pattern is public. Successful runs test correctness and resource use. Their timings cannot establish vote privacy or deployment readiness.
