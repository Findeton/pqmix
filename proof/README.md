# Local public proofs

The Rust proof host implements cast and single-row proofs with a RISC Zero 3.1.0 composite STARK. The guest executes the same byte-level relation as the native Rust fixture generator. The trusted verifier embeds the guest image ID from [image-id.hex](image-id.hex). A separate board application supplies the expected public statement. See the [board audit](board/README.md) and [synthetic election](election/README.md).

## Build on Apple Silicon

Install the host Rust 1.96.0 toolchain with rustup. From the checkout root, run the following commands. The build directory lives outside the checkout so Cargo can resolve the proof crates independently of the older mixnet's vendored dependencies. The downloaded archives are official tagged releases. The commands below verify both archive hashes before extraction.

```sh
set -eu
umask 077
repo="$PWD"
build="$(dirname "$repo")/proof-work"
mkdir -p "$build/tools" "$build/rust"
cd "$build"
curl -fL -o cargo-risczero-aarch64-apple-darwin.tgz https://github.com/risc0/risc0/releases/download/v3.1.0/cargo-risczero-aarch64-apple-darwin.tgz
curl -fL -o rust-toolchain-aarch64-apple-darwin.tar.gz https://github.com/risc0/rust/releases/download/r0.1.97.0/rust-toolchain-aarch64-apple-darwin.tar.gz
echo '3b50b0393b8e4158e7129add4cfe0cbc536e994b5abc6a3a435e1e6b841c0990  cargo-risczero-aarch64-apple-darwin.tgz' | shasum -a 256 -c -
echo '85070d82aebbe8e1027e75f2cd0c781f5c82c0ae7e06697218be9d8b71dec15d  rust-toolchain-aarch64-apple-darwin.tar.gz' | shasum -a 256 -c -
tar -xf cargo-risczero-aarch64-apple-darwin.tgz -C tools
tar -xf rust-toolchain-aarch64-apple-darwin.tar.gz -C rust
echo '52651dc0fd0afbe6cf91bf6bf67f7da63c56a1d5f3fdcdda617f9c75e3eae5fd  tools/r0vm' | shasum -a 256 -c -
cargo +1.96.0 build --release --locked --jobs 2 --manifest-path "$repo/proof/tools/Cargo.toml" --target-dir "$build/tools-target"
driver="$build/tools-target/release/pqmix-tools"
"$driver" build "$repo/proof" "$build" "$build/rust/bin/rustc"
export PQMIX_R0VM="$build/tools/r0vm" RAYON_NUM_THREADS=2
host="$build/host-target/release/pqmix-proof"
guest="$build/pqmix-guest.bin"
```

The operator authenticates the r0vm release before it receives a witness. On the tested Apple Silicon installation the extracted r0vm SHA-256 is `52651dc0fd0afbe6cf91bf6bf67f7da63c56a1d5f3fdcdda617f9c75e3eae5fd`. Proving and execution require an explicit absolute `PQMIX_R0VM` path. The observer verifies with its own independently installed host executable. The build checks the frozen image ID. The tool, host, guest and fixture crates each pin their transitive dependencies in a Cargo lockfile. The guest compiler is RISC Zero r0.1.97.0, commit `e638c6cfea1eff5fbbb24a27e60538e3760d21b8`. The host packer combines its user ELF with the pinned V1 compatibility kernel before computing the image ID. [RISC Zero v3.1.0](https://github.com/risc0/risc0/releases/tag/v3.1.0) · [Guest toolchain](https://github.com/risc0/rust/releases/tag/r0.1.97.0)

## Generate and verify a synthetic row and cast

Without a seed file the generator uses a fresh 32-byte OS seed. This example passes an explicitly public seed so others can reproduce its synthetic inputs byte-for-byte. The two measured fixtures have separate run-specific fingerprints. The row authenticates one hidden input on a 100,000-position first-stage board with a 17-sibling path. The cast checks all six ML-KEM-1024 encapsulations. For these commands, keep the variables and working directory from the build example. Each proof output must be a fresh path.

```sh
set -eu
xxd -r -p "$repo/proof/evidence/public-example-seed.hex" > public-example.seed
echo '630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd  public-example.seed' | shasum -a 256 -c -
CARGO_TARGET_DIR="$build/relation-target" cargo +1.96.0 run --locked --release --manifest-path "$repo/proof/relation/Cargo.toml" --features fixtures --bin pqmix-fixture -- cast cast.witness cast.journal public-example.seed
CARGO_TARGET_DIR="$build/relation-target" cargo +1.96.0 run --locked --release --manifest-path "$repo/proof/relation/Cargo.toml" --features fixtures --bin pqmix-fixture -- row row.witness row.journal public-example.seed
"$host" execute "$guest" cast.witness cast.journal
"$driver" measure cast-prove.json "$host" prove "$guest" cast.witness cast.journal cast.receipt
"$host" verify cast.journal cast.receipt
"$driver" measure row-prove.json "$host" prove "$guest" row.witness row.journal row.receipt
"$host" verify row.journal row.receipt
"$driver" check-receipt "$host" row.journal row.receipt
```

The verifier's successful stdout is exactly `proof_verification=pass` followed by a newline. It checks the expected public journal, the pinned image, unconditional successful execution and a direct composite STARK. It refuses fake receipts, compressed proof types, unresolved assumptions, trailing data and an environment containing `RISC0_DEV_MODE`. The native host reads a maximum 64 KiB witness and 256 MiB receipt. Every guest run uses a local r0vm subprocess. The verifier needs only its installed binary, independently authenticated expected public journal, and receipt. It does not need the witness, prover, guest ELF, public network or a secret verification key.

At 11:13 UTC on 4 December 2026 the Rust-only build had reproduced the pinned image. The complete cast matched its 173-byte expected journal and the first-stage row matched its 290-byte expected journal. The cast proof was running and its 100,000-position row comparison was queued. Independent receipt and full-election verification were pending. A row receipt covers one opening. The board audit enforces full coverage, uniqueness and agreement with the fixed boards. [Rust execution and test records](evidence/rust-tools-transcript.txt) · [Evidence and measurements](evidence/README.md)

The observer uses the pinned SDK's default verifier context with development mode disabled. The application requires direct composite receipts with no assumption receipts and Poseidon2 segment seals. The pinned SDK checks the RISC-V circuit and protocol identifiers, seal integrity, and consistency of the claim and expected image. The local prover is configured for a power-of-two segment limit of 18. The verifier permits supported segment sizes for the same claimed computation. The size limit is a resource parameter, and these receipts expose their execution shape. [Pinned verifier implementation](https://github.com/risc0/risc0/blob/v3.1.0/risc0/zkvm/src/receipt/segment.rs) · [Pinned circuit verifier](https://github.com/risc0/risc0/blob/v3.1.0/risc0/circuit/rv32im/src/lib.rs)

To check the Rust measurement guard and the host verifier, run these commands from the same build directory. The final test uses a genuine receipt to check that the pinned verifier rejects a different trusted image and a changed segment seal.

```sh
set -eu
cargo +1.96.0 test --release --locked --manifest-path "$repo/proof/tools/Cargo.toml" --target-dir "$build/tools-target"
CARGO_TARGET_DIR="$build/host-target" cargo +1.96.0 test --release --locked --manifest-path "$repo/proof/host/Cargo.toml"
PQMIX_TEST_RECEIPT="$build/row.receipt" PQMIX_TEST_JOURNAL="$build/row.journal" CARGO_TARGET_DIR="$build/host-target" cargo +1.96.0 test --release --locked --manifest-path "$repo/proof/host/Cargo.toml" genuine_receipt_rejects_wrong_trusted_image -- --ignored
```

## Privacy boundary

A direct composite receipt publishes its number of segments, its segment claims and the commitments to boundary states. The seal includes the padded trace sizes. In the pinned honest prover, the public shutdown field is a fixed split threshold on nonfinal segments and zero on the final segment. The local prover separately reports exact user cycles. A prover with the private row witness sees the predecessor index, opening seeds and the stage-wide tag key. Disclosing one row witness lets its holder match every output tag in that stage to the corresponding input index. Traces and witnesses belong to the private proving role. The program and profile do not enforce a fixed execution shape or establish that these fields have the same distribution when honest votes are exchanged. RISC Zero explicitly describes execution-length leakage for the direct RISC-V proof and says its zkVM zero-knowledge goal lacks a written mathematical proof. Its published soundness target uses a random-oracle model and the Toy Problem conjecture. The voting reduction would additionally need an appropriate adaptive post-quantum simulation and extraction theorem for the instantiated proof. This implementation carries no 128-bit security claim, classical or quantum. End-to-end voter anonymity remains unproved. A locally verified receipt establishes evidence about execution under the proof system's assumptions. [RISC Zero cryptographic security model](https://dev.risczero.com/api/security-model) · [RISC Zero receipt verification](https://dev.risczero.com/api/zkvm/receipts) · [Pinned receipt field assignments](evidence/receipt-fields.md)


Haböck and Al Kindi's Theorems 7 and 8 establish perfect honest-verifier zero knowledge for particular interactive polynomial protocols with specified masking, quotient decompositions and query bounds. Their revised paper reports earlier implementation gaps were patched. Applying those theorems here would require matching the pinned prover to those exact protocols, accounting for its public metadata, and establishing the needed noninteractive quantum security property. RISC Zero also maintains an advisory discussing the distinction. [Haböck–Al Kindi, 2024/1037](https://eprint.iacr.org/2024/1037) · [RISC Zero advisory](https://github.com/risc0/risc0/security/advisories/GHSA-5xgj-pmjj-gw49)
