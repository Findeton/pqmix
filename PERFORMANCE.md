# Performance on felix4

At the reviewed production revision `1b30ef978c3a`, 1,000 synthetic ballots with three choices yielded the tally [334,333,333]. On one thread the producer used 833.803 wall / 806.756 CPU seconds and 4,341,760 peak resident bytes. Independent two-pin verification took 168.848 wall / 163.704 CPU seconds and 4,100,096 resident bytes. The public archive occupied 11,548,813 bytes. Against the same-host historical STEP median of 3.260185 CPU seconds, that is **247.5×** for the producer including its internal checks, or **297.7×** with the separate public audit. The run stayed within 4 GB process RAM at this size and exceeded the 2× CPU budget. Additional list and menu sizes and the final diagnostics-only CLI revision are being measured separately. [Exact production source and raw row](measurements/felix4-reviewed.json)

## Earlier production revision

The machine was a shared Intel Xeon Platinum 8481C Linux guest (6.1.0-57-cloud-amd64). The main table records revision `5f9a781408c5`. Later branch revisions preserve its public format and change the private proof schedule and performance. Each process ran in an offline Docker container with a one-CPU quota, 2 GiB memory limit and nice 10. The native x86-64 executable used Rust 1.96.0, locked release dependencies and a single thread. Its SHA-256 was `04095d6b7879cbe9e00f743b1993c1c4e18480e85125904e22deed30a111e5dd`. Each row used fresh OS randomness and a fixed vote pattern cycling through 1, 2 and 3. Three mixers and two opening trustees operated in one producer process. A new process verified the resulting public archive against both pins. The operator independently checked the final publication digest with Python's standard-library BLAKE2b.

| Real ballots | Padded wires | Archive bytes | Create and internal checks, wall / CPU s | Separate public verification, wall / CPU s | Producer / verifier peak RSS, bytes |
|---:|---:|---:|---:|---:|---:|
| 1 | 2 | 1,839 | 0.128 / 0.125 | 0.028 / 0.027 | 2,965,504 / 2,740,224 |
| 3 | 4 | 8,273 | 0.476 / 0.473 | 0.107 / 0.106 | 2,904,064 / 2,551,808 |
| 8 | 8 | 25,877 | 1.426 / 1.411 | 0.347 / 0.346 | 2,990,080 / 2,633,728 |
| 32 | 32 | 176,813 | 10.247 / 10.166 | 2.343 / 2.285 | 2,973,696 / 2,629,632 |
| 128 | 128 | 1,001,741 | 56.502 / 55.876 | 12.108 / 11.996 | 2,965,504 / 2,879,488 |
| 1,000 | 1,024 | 11,548,813 | 638.055 / 633.568 | 140.908 / 139.812 | 3,907,584 / 4,198,400 |

The 1,000-ballot tally was `[334, 333, 333]`. Wall time includes public file I/O. CPU is child user plus system time from `wait4`. Each Rust process reported its own Linux VmHWM before exit under `PQMIX_REPORT_RSS=1`. The meter, filesystem cache, physical entropy collection and other processes are outside these RSS measurements. All timings in the table are single runs. The compact [measured rows](measurements/felix4.json) retain the unrounded data.

```sh
cargo build --release --locked
/usr/bin/time -f 'wall=%e user=%U system=%S' env PQMIX_REPORT_RSS=1 ./target/release/pqmix-ppat demo 1000 archive.bin
# Use the input and publication pins from the completed synthetic run.
/usr/bin/time -f 'wall=%e user=%U system=%S' env PQMIX_REPORT_RSS=1 ./target/release/pqmix-ppat verify archive.bin "$PIN" "$PUBLICATION"
```

Three earlier positive elections on the same Linux machine with 1,000 STEP Ristretto ballots gave medians of 3.260185 CPU seconds, 3.274691 wall seconds and 17,543,168 resident bytes. STEP included signed ballot checks, three mixes, six verified endorsements and a three-of-three release. It had no external second verifier timed. The PPATS producer with internal checks alone used **194.3×** that CPU. Including the independent audit gives **237.2×** the same baseline. The PPATS run used a two-of-three release, simulated roles and external board authentication as an assumption. The measurements rule out the 2× CPU goal for this implementation. The 4 GB per-process RAM budget held at the tested sizes. No numeric disk budget was specified. The largest public archive in this table was 11.55 MB. Final-review capacity and timing samples are measured separately from this original cohort. Memory grew with list size. [Same-host baseline and method](https://github.com/Findeton/pqmix/blob/bf46270a7fdee98a985e4e04e16aa5a2deec6387fedc40bf1729026a09e1af2a/specialized-measurements.tex)

## Phase profile at revision `5f9a781408c5`

A separately instrumented release example using the original production kernel invoked the production library, streamed its public output into a counting sink and read the calling thread's scheduled CPU time from Linux `/proc/thread-self/schedstat`. The phase boundaries are the final public byte of each section. The measurements include production's cast, private switch and public switch checks. Disk writes and the independent verifier are excluded. Minor clock quantization affects the shortest phases.

| Real ballots | Setup CPU s | All casts CPU s | Mix 1 CPU s | Mix 2 CPU s | Mix 3 CPU s | Final openings CPU s | Secret stream bytes consumed |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 6 (plus 2 dummies) | 0.004 | 0.108 | 0.445 | 0.422 | 0.452 | 0.056 | 41,608 |
| 128 | 0.008 | 2.159 | 18.419 | 17.720 | 18.438 | 0.987 | 1,666,568 |

For 128 ballots the three mixes used 94.5% of producer CPU. Casting with its two proof checks averaged 16.9 ms per ballot, and openings averaged 7.7 ms. Those two phases alone consumed 24.6 ms per ballot against the 1,000-ballot allowance of 6.52 ms per ballot. Native per-ballot averages do not establish browser latency. The current curves and per-switch proofs need changes beyond streaming or parallel scheduling. A candidate for a classical efficiency comparison is the whole-list PPATC/Wikström construction. Its proof needs matching encryption, proofs and public projection. A quantum-capable election-time adversary requires a separate construction and argument. [PPATC/Wikström paper](https://eprint.iacr.org/2020/1331)

```sh
cargo run --release --locked --example entropy_budget -- 128
```

For n real ballots, K choices, N = max(2, next power of two of n), the three Beneš networks use S = 3 (N/2)(2 log₂ N − 1) two-way switches. Each stores two 96-byte commitments and six 32-byte scalars. A real cast is 96 + 64K bytes, a dummy cast is 160 bytes, a final opening is 49 bytes and the header is 141 bytes. The archive size in bytes follows exactly from its encoding.

```text
141 + n(96 + 64K) + (N − n)160 + 384S + 49N
```

At K = 3 there are 29,184 switches for 1,000 ballots. At 100,000 the geometry would require 131,072 wires and 6,488,064 switches, producing 2,531,610,765 public bytes. The implementation caps real ballots at 1,024. A 100,000-ballot run, peak RAM at that size, a distributed deployment and the complete cost of private secure channels remain unmeasured.

## Private randomness

Perfect hiding in the stated archive experiment requires fresh independent uniform secret coins throughout. For K = 3 the producer accepts 5(3n + N − n) scalar draws for casts, 18S for the shuffles, two per wire for trustee openings and two for a nondegenerate dealer pair. Each scalar attempt uses 32 bytes with acceptance probability q/2²⁵⁵ for the BLS scalar order q. The expected source consumption per accepted scalar is approximately 35.3322 bytes. Add 32 bytes for a session and approximately 24(N − 1) for three Fisher–Yates permutations. This estimate neglects the tiny rejection/abort corrections for keys and bounded indices. It gives approximately 19.19 MB of uniformly random private input at 1,000 votes, and 4.20 GB at the hypothetical 100,000. The source can be consumed incrementally. The measured OS stream demonstrates consumption and throughput, while the entropy assumption requires its own evidence.

The separate hash-based commitment experiment constructed, encoded, decoded and checked 1,000 commitments in 0.001646 s, giving 178,000 public bytes. It excludes cast proofs, shuffling, trustees and tallying.

```sh
cargo run --locked --release --example hiding_commitment -- 1000
```
