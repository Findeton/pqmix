# Specialized proof budget diagnostic

This standalone Rust executable measures a synthetic stage-0 batch using the frozen production relation. It does not participate in elections. Run it in a private directory on a machine with sufficient headroom. The 100,000-ballot fixture occupies 1,844,400,000 bytes for the two public boards and 11,600,000 bytes for compact private openings, input-order digests and the actual permutation. The synthetic voting pattern is public. Each setup uses new OS entropy.

Build with the pinned toolchain from outside the repository's historical Cargo vendor configuration. Set `REPO` to an absolute checkout path and `WORK` to a new owner-only scratch directory.

```sh
set -eu
umask 077
mkdir -p "$WORK"
cd "$WORK"
export CARGO_TARGET_DIR="$WORK/target"
cargo +1.96.0 build --locked --release --manifest-path "$REPO/proof/specialized-bench/Cargo.toml"
cargo +1.96.0 build --locked --release --manifest-path "$REPO/proof/tools/Cargo.toml"
BENCH="$CARGO_TARGET_DIR/release/pqmix-specialized-bench"
METER="$CARGO_TARGET_DIR/release/pqmix-tools"
"$METER" measure --rss-limit-mib 3814 "$WORK/gen-1000.json" "$BENCH" prepare 1000 "$WORK/n1000"
"$METER" measure --rss-limit-mib 3814 "$WORK/cutoff.json" "$BENCH" prove-cutoff "$WORK/n1000" 10 || test "$?" -eq 152
"$METER" measure --rss-limit-mib 3814 "$WORK/gen-100000.json" "$BENCH" prepare 100000 "$WORK/n100000"
```

`prepare` calls `SyntheticTransport::write_cast` and `mix` with six new ML-KEM-1024 keys. A separate native pass decapsulates, checks the opening commitment and GCM tag for every predecessor, and matches the decrypted digest to one unique actual successor. The two positional Merkle roots and stage pin come from this local synthetic fixture. The recorded private order resolves to Waksman controls. The READY marker is written only after the complete check. This operation generates zero cast and shuffle proofs.

`prove-cutoff` first calls the production `FrozenStage::new` against both pins and prepares the genuine witness. Immediately before `argument::prove` it installs a POSIX CPU limit rounded up to the next whole second and prints the starting CPU counter. A second marker comes from inside the first real commitment evaluation in the 512-repetition computation. The prover writes only to an anonymous scratch file with a 256-MiB file-size ceiling. The success branch calls the public verifier. Even the measured one-row first-stage proof is 597 MB, above this diagnostic's 256 MiB file ceiling. Use the ordinary batch command to produce and verify a complete strict proof. A CPU stop is SIGXCPU, recorded as -24 by the Darwin meter and as 152 by the shell. Neither a CPU stop nor a file-size stop accepts a proof. The `shape` command evaluates the full clear relation and computes its exact serialization length; it does not generate a proof.

For the production capture and the authenticated freeze, use the two commands below on each fixture size. Run the commands in sequence. The Apple measurement used a 3,814 MiB process-tree RSS ceiling and a second monitor that stops the 100,000-row test at critical global memory pressure. A pressure stop exits with code 75. Both authentic stage pins are supplied by this synthetic fixture. Its public voting pattern carries no privacy claim.

```sh
for n in 1000 100000; do
    "$METER" measure --rss-limit-mib 3814 "$WORK/n$n-freeze.json" "$BENCH" production-freeze "$WORK/n$n"
    "$METER" measure --rss-limit-mib 3814 "$WORK/n$n-route.json" "$BENCH" production-route "$WORK/n$n"
done
```

`production-freeze` opens both real board endpoints using the same `pqmix_batch_io::BatchPublic` path as the batch command and observer. Large files are captured into private immutable snapshots, then authenticated by the production `freeze` operation. Small files are read into owned byte buffers. `production-route` retains both authenticated endpoints, allocates genuine private digests and switch controls, runs the in-place Waksman routing routine and hashes every actual successor to check the routed output. The build script compiles the frozen production range guard, routing network and private routing function verbatim with a visibility wrapper used only in this benchmark. The measurements give the digest of those functions. Per-row Boolean decryption, Boolean hashing and the proof transcripts are outside the routing probe.

The historical comparison commands are `freeze` and `route` for ordinary owned vectors and `mapped-freeze` and `mapped-route` for a read-only mapping of an owner-controlled file. The latter requires an external guarantee that the file is never mutated or truncated during the run. The production capture establishes a private stable image even if an untrusted party subsequently changes the submitted board. The following reproduces the diagnostic mapping comparison.

```sh
for n in 1000 100000; do
    "$METER" measure --rss-limit-mib 3814 "$WORK/n$n-mapped-freeze.json" "$BENCH" mapped-freeze "$WORK/n$n"
    "$METER" measure --rss-limit-mib 3814 "$WORK/n$n-mapped-route.json" "$BENCH" mapped-route "$WORK/n$n"
done
```

The measured 1,000-row production freeze plus route peaked at 33,882,112 resident bytes. The same operations at 100,000 rows used 2,058,420,224 resident bytes. They measured increasing memory with list size. The CPU cutoff at 1,000 rows yielded no receipt. The meter records all exit values and the exact commands. The separate small-count measurements include completed public verifications. [Budget measurements and wire-size estimates](../../evidence/kem/specialized-budget-diagnostic.json) · [Strict batch proof measurements](../../evidence/kem/specialized-batch-measurements.json) · [Strict cast measurement](../../evidence/kem/specialized-cast-benchmark.json) · [STEP baseline](../../evidence/kem/specialized-step-baseline.json)

The routing source digest in the benchmark covers the network and route-in-place function bodies. Separate tests and the authenticated production binary cover the range guard.
