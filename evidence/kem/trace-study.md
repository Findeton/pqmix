# Honest-input trace measurements

**The exact mixer-row user-cycle counts depend on the private predecessor index in these public test elections.** Each public operation had one ordered vector of padded segment sizes in the 144 cases. These findings concern different counters. The pinned honest prover writes its configured split threshold into the public seal’s `shutdown_cycle` field. The observer still sees segment sizes and boundary commitments. The experiment establishes no voter anonymity for composite receipts. [Raw counters and journal digests](trace-study.csv) · [Recorded reruns and tool hashes](trace-study-rust.json)

| Operation | Cases | Segments | Ordered trace sizes in rows | Total padded cycles | Observed user cycles |
| --- | ---: | ---: | --- | ---: | ---: |
| Cast | 36 | 150 | 150 × 262,144 | 39,321,600 | 31,837,716–31,840,323 |
| Mixer 0 | 36 | 24 | 23 × 262,144 followed by 131,072 | 6,160,384 | 4,976,404–4,976,409 |
| Mixer 1 | 36 | 20 | 20 × 262,144 | 5,242,880 | 4,176,186–4,176,191 |
| Mixer 2 | 36 | 17 | 16 × 262,144 followed by 65,536 | 4,259,840 | 3,388,311–3,388,317 |

## Dependence on the row positions

Write `w(x)` for the number of set bits in the zero-based index `x`, `i` for the predecessor position, and `o` for the public output position. In **all 108 observed row executions**, total user cycles equalled `K − w(i) − w(o)`. Within each stage, every segment outside those listed below had the same user-cycle count across the 36 observations. Segment numbers in this table start at one.

| Stage | K | Measured user cycles in segments that varied |
| --- | ---: | --- |
| 0 | 4,976,410 | Segment 18 equalled `209,037 − w(i)`. The final segment equalled `69,238 − w(o)`. |
| 1 | 4,176,192 | The final segment equalled `129,598 − w(i) − w(o)`. |
| 2 | 3,388,317 | The final segment equalled `5,861 − w(i) − w(o)`. |

The guest’s Merkle path computation branches on successive position bits for both paths. The fit is a property of the measured user counters on these inputs. Each election samples 12 of the 144 possible ordered input/output pairs per stage. Across elections, stages 0, 1 and 2 contain 32, 33 and 33 distinct pairs. Stages 0 and 1 omit the pair `(0,0)`. The observed extrema therefore provide no bound for other permutations or values of N. The executor exposes session-level paging and reserved cycles here. We did not measure the distance from each individual segment’s pre-padding length to its next power-of-two boundary. [Guest path computation](../../proof/relation/src/lib.rs)

The cast user-cycle totals were 31,837,716, 31,840,323 and 31,838,654 for elections 0, 1 and 2. Each election’s 12 casts had an identical per-segment user-cycle vector across its four instances of each vote label. The three election vectors differ in eight segment positions. The elections also differ in public keys and coins.

## What a receipt exposes

The pinned RV32IM code makes the following distinction for an honestly generated composite receipt. This is a source inspection of SDK 3.1.0 and circuit 4.1.0 at commit `22c5fb90522cb4d9427d4af6c05e747d20be2b7f`. We did not generate or inspect a receipt for any of these 144 inputs.

| Quantity | Source and meaning |
| --- | --- |
| Executor user cycles | The segment API reports `segment.user_cycles()`, taken from `inner.suspend_cycle`. The circuit executor assigns the segment’s actual user count to this field. This is the quantity measured in the formulas above. [API callback](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/zkvm/src/host/api/server.rs#L1106-L1116) · [Session accessor](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/zkvm/src/host/server/session.rs#L125-L136) · [Segment construction](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/circuit/rv32im/src/execute/executor.rs#L151-L171) |
| Public `shutdown_cycle` | The RV32IM prover writes `segment.segment_threshold` to this public global, and the low-level seal decoder reads it. For this profile the honest executor sets the nonfinal threshold to `2^18 − 25,000 = 237,144` and the final threshold to zero. These values are distinct from the row’s witness-dependent user counts. [Prover assignment](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/circuit/rv32im/src/prove/witgen/mod.rs#L306-L312) · [Executor split and final thresholds](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/circuit/rv32im/src/execute/executor.rs#L225-L350) · [Threshold allowance](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/zkvm/src/host/server/exec/executor.rs#L205-L212) · [Raw claim decoding](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/circuit/rv32im/src/lib.rs#L123-L173) |
| Public padded shape | The composite contains its ordered segment receipts. For each seal the verifier reads the trace exponent and checks the public `total_cycles` equals `2^po2`. [Composite format](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/zkvm/src/receipt/composite.rs#L38-L65) · [Circuit verifier](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/circuit/rv32im/src/lib.rs#L51-L94) |
| Public boundary claims | Each segment carries its seal and a receipt claim including boundary states. The higher-level decoder constructs the claim from state digests, exit, input and output, with a zero post-state digest on a normal halt. Its code omits the shutdown global from that claim. Its proposed threshold check is commented out. The honest-prover field assignment above therefore gives no verification guarantee about a malicious prover’s choice of that field. [Segment format](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/zkvm/src/receipt/segment.rs#L38-L65) · [Higher-level decoder](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/zkvm/src/claim/receipt.rs#L154-L186) |

The designated shutdown field does not disclose the measured user-cycle statistic for this honest prover. We have no hiding or simulation result for the remaining seal data, public boundary commitments, proof serialization or receipt length. **The example’s user counters must stay private for any non-public witness.** Its public-seed research inputs were deliberately chosen for disclosure.

## Sampling and accounting

The three seeds are SHA-256 of ASCII `pqmix/trace-diagnostic/v1/seed/` followed by the single decimal digit 0, 1 or 2. Each seed generates a separate 12-ballot election. We executed all 12 casts and all 12 rows from each of the three stages, including every predecessor index from 0 to 11. Every guest halted successfully and matched its expected public journal. The 7,596 segments belong to 144 related executions. These fixtures have a public vote pattern and are separate from fresh receipt benchmarks and the terminal interoperability vector. The driver infers cast labels from the fixture rule `1 + slot mod 3`. It infers the originating cast slot of a row by following the fixture permutations. The CSV records the deliberately public seed, positions and SHA-384 of the exact public journal. The published files contain no private witness files. [Fixture generator](../../proof/relation/src/bin/fixture.rs) · [Rust study driver](../../proof/diagnostics/src/main.rs)

Ordered `po2` values and user counters come directly from the SDK segment array. The driver checks consistency with the same executor’s log. `SessionInfo::cycles()` itself sums the segment user counters. The executor assigns reserved cycles as the residual after user and paging cycles. Both equalities are implementation accounting identities. Columns ending in `_rle` use ordered `value*repetitions` runs. Every `receipt_status` cell is `not_proved`. A blank `receipt_bytes` records an unmeasured size. [API cycle definitions](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/zkvm/src/host/api/mod.rs#L388-L425) · [Executor accounting](https://github.com/risc0/risc0/blob/22c5fb90522cb4d9427d4af6c05e747d20be2b7f/risc0/circuit/rv32im/src/execute/executor.rs#L300-L363)

## Reproduce

The Rust study driver launches a fresh Rust fixture and executor for each group on a single Apple M1 Pro running macOS 26.6.2. It supplies an explicit child environment, uses one Rayon worker, records user and padded cycles independently of receipt generation, and compares every journal byte. The two independent runs each regenerated all three elections. Both CSVs had 144 distinct journal identifiers, 89,350 bytes, and SHA-256 `fcf82d335ba136bd6d7a86dfb0c481d6aaffa9ff82b73d7049f96c56a77a2f82`. Their complete bytes matched the published file. Other architectures and toolchains are unmeasured. [Run commands, binary fingerprints and comparison exits](trace-study-rust.json)

Begin at the repository root and set `build` to the absolute directory used for the pinned local proof build. Run from outside the repository when invoking individual Cargo manifests, so each lock resolves independently of the original Ring-LWE workspace’s vendored dependencies. [Build instructions](../../proof/README.md)

```sh
set -eu
repo=$(pwd -P)
build=/absolute/path/to/pqmix-proof-build
cd "$build"
cargo +1.96.0 build --release --locked --target-dir "$build/host-target" \
  --manifest-path "$repo/proof/host/Cargo.toml" --example trace_session
cargo +1.96.0 build --release --locked --target-dir "$build/host-target" \
  --manifest-path "$repo/proof/relation/Cargo.toml" --features fixtures --bin pqmix-fixture
cargo +1.96.0 build --release --locked --target-dir "$build/host-target" \
  --manifest-path "$repo/proof/diagnostics/Cargo.toml"
out=$(mktemp -d)
for run in a b; do
  nice -n 15 "$build/host-target/release/pqmix-trace-study" \
    --fixture "$build/host-target/release/pqmix-fixture" \
    --executor "$build/host-target/release/examples/trace_session" \
    --guest "$build/pqmix-guest.bin" --r0vm "$build/tools/r0vm" --out "$out/$run.csv"
done
cmp "$out/a.csv" "$out/b.csv"
cmp "$out/a.csv" "$repo/evidence/kem/trace-study.csv"
```
