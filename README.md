# Two-board voting with classical live security

A fresh Rust implementation mixes synthetic, single-choice ballots on a public commitment board and a confidential ciphertext board. Three mixers prove each routing decision. Two of three trustees open the shuffled votes. An independent reader can verify the public archive against two independently authenticated pins for the input and the final publication. The implementation runs all private roles on one machine.

The default CLI uses an operating-system CSPRNG. The archive has an information-theoretic privacy argument for honest completed elections with independent uniform secret randomness. Its group-based live proofs and secret-board encryption require classical assumptions. A quantum-capable active participant is outside this profile. The decision after the NSA guidance, the public-data experiment and the remaining assumptions are in the [security analysis](SECURITY.md). [Design](DESIGN.md) · [Measured proof costs](PERFORMANCE.md) · [Review record](REVIEWS.md)

The final felix4 build mixed and audited 1,000 synthetic ballots on one thread. Producing the election used 749.09 CPU seconds and a separate public verification used 138.30. Peak process RAM was 4.28 MB and the public archive occupied 11.55 MB. Together they used 272.2 times the same-machine STEP baseline. An independent release rebuild used 832.90 CPU seconds including public verification (255.5× STEP) and peaked at 4.33 MB. The current proof misses the 2× CPU target. The [measurements](PERFORMANCE.md) give the two workloads, raw data, role limits and scale curve. The [whole-list proof candidate](SECURITY.md#a-whole-list-proof-candidate) describes the security and performance checks for a replacement.

## Run

Use Rust 1.96.0 on Unix. The only project sources are Rust. Download locked dependencies once, then runs can be offline.

```sh
cargo build --locked --release
cargo test --locked
cargo test --locked --release
cargo clippy --locked --all-targets -- -D warnings
cargo fmt --all -- --check
./target/release/pqmix-ppat demo 8 election.bin
```

Retain the two 128-character hexadecimal values printed after `pin=` and `publication=`. Set PIN and PUBLICATION to those values for verification. In an election, the verifier would obtain the input pin when voting closes and the publication pin when tallying finishes, each through an authenticated channel independent of the archive. This example uses two locally generated fixture pins.

```sh
./target/release/pqmix-ppat verify election.bin "$PIN" "$PUBLICATION"
```

The eight-ballot example returns counts `[3, 3, 2]`. The CLI permits 1–1,024 ballots. An optional final argument sets the public menu size in both demo modes, from 2 through 16. The default is three choices. Zero is reserved for padding. In the single-choice example the mix is used to exercise individual shuffled-ballot publication. An aggregate-only election could instead use a proven one-hot encoding and a homomorphic tally. The archive is published atomically to a new path after all checks succeed. Accept the printed pins only after the producer exits successfully. A separate `demo-tape` entry point reads all the secret draws from standard input. It requires a private, fresh, independent uniform source to support the archive theorem. A short stream fails closed.

The separate [hash-based commitment experiment](SECURITY.md#hash-based-research-path-for-a-quantum-capable-election-time-adversary) takes a first step toward a post-quantum live profile. The complete runnable mixnet uses the PPATS profile.

## Implementation

- [Group operations and randomness](src/group.rs) implement PPATS using the checked BLS12-381 library, rejection sampling, an RFC 9380 generator and length-framed BLAKE2b transcripts. [Dependency provenance](DEPENDENCIES.md)
- [Proofs](src/proof.rs) share a disjunctive Schnorr implementation across public commitments and private ciphertexts. [Routing](src/routing.rs) realizes a uniformly sampled permutation with a fixed Beneš network.
- [Election](src/election.rs) verifies casts and both views of every switch before creating a value eligible for trustee opening. [Threshold opening](src/threshold.rs) checks distinct registered shares and verifies pairing openings.
- [Public archive](src/archive.rs) uses fixed-size canonical subgroup elements and lengths inferred from the authenticated header. Proofs are streamed by layer. The verifier holds the current wires and the initial public casts, bounded by the menu size. The producer also holds O(N log N) one-byte routing decisions for a single mixer. [Tests](src/tests.rs) · [CLI tests](tests/cli.rs) · [Stable public test vector](testdata/README.md)

The synthetic vote pattern is public. Successful runs test correctness and resource use. Their timings cannot establish vote privacy or deployment readiness.
