# Performance on felix4

## Release result for 1,000 ballots

The release at `d1e030fd602f` verified a complete election with 1,000 synthetic ballots, three choices, three mixers and two opening trustees. A separate process of the same binary checked both pins and recovered `[334, 333, 333]`. The archive occupied 11,548,813 bytes and peak process RSS was 4,280,320 bytes. The SHA-256 of the measured native executable was `3985f0e18ccc3e330f7f59717167390a626e9a67bea151b6c5bb2ae95ee26a99`. [Raw results and source revisions](measurements/felix4-reviewed.json)

| Phase | Wall seconds | CPU seconds | Peak process RSS, bytes |
|---|---:|---:|---:|
| Generate, mix, open and verify internally | 764.363 | 749.087 | 4,280,320 |
| Separate public verifier process | 139.328 | 138.303 | 3,981,312 |

Three earlier complete, signed 1,000-ballot STEP/Ristretto trials on the same Linux guest had medians of 3.260185 CPU seconds, 3.274691 wall seconds and 17,543,168 resident bytes. That timer included ballot checks, three mixes, six verified endorsements and three-of-three decryption. The two-of-three PPATS producer alone used 229.8× STEP's CPU. Including a second public replay raises the PPATS cost to 887.390 CPU seconds, 272.2× the same baseline. STEP had no separately timed external replay. The budget was 6.520370 CPU seconds. Process RAM was below 4 GB throughout the tested range. No numeric disk ceiling was specified. [STEP source, results and role coverage](https://github.com/Findeton/pqmix/blob/bf46270a7fdee98a985e4e04e16aa5a2deec6387fedc40bf1729026a09e1af2a/specialized-measurements.tex)

## Scaling and repeat measurements

The scale campaign used source `1b30ef978c3a` and binary SHA-256 `f01f90ea28604784e3ac82e350cc58f199045ebb6a888943429e4b6f8985f758`. This source contains the final mix protocol, full-field OR work schedule, election-key multiplication cache and consumed decryption authorizations. The later release changed optional diagnostic output handling and the separate experimental hash commitment. The table and the release result above identify their actual executables.

| Ballots | Choices | Trial | Archive bytes | Create and internal checks, wall / CPU s | Separate public check, wall / CPU s | Producer / verifier peak RSS, bytes |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 3 | 1 | 1,839 | 0.123 / 0.121 | 0.027 / 0.027 | 3,211,264 / 2,633,728 |
| 3 | 3 | 1 | 8,273 | 0.676 / 0.616 | 0.160 / 0.140 | 3,264,512 / 2,633,728 |
| 8 | 3 | 1 | 25,877 | 1.739 / 1.711 | 0.423 / 0.411 | 3,125,248 / 2,658,304 |
| 32 | 3 | 1 | 176,813 | 13.961 / 12.962 | 3.036 / 2.819 | 3,117,056 / 2,678,784 |
| 128 | 3 | 1 | 1,001,741 | 71.822 / 69.825 | 13.771 / 13.618 | 3,260,416 / 2,985,984 |
| 128 | 3 | 2 | 1,001,741 | 72.445 / 70.115 | 15.823 / 14.876 | 3,264,512 / 2,908,160 |
| 512 | 3 | 1 | 5,186,189 | 378.576 / 365.091 | 73.206 / 71.499 | 3,723,264 / 3,518,464 |
| 1,000 | 3 | 1 | 11,548,813 | 833.803 / 806.756 | 168.848 / 163.704 | 4,341,760 / 4,100,096 |
| 1,024 | 16 | 1 | 12,403,853 | 921.966 / 893.434 | 184.051 / 176.848 | 5,619,712 / 6,770,688 |

At the supported maximum of 1,024 ballots and 16 choices all 16 counts were 64. The archive occupied 12,403,853 bytes and either process used at most 6,770,688 resident bytes. Peak RSS grew with problem size. The 128-ballot row was repeated. Each remaining row and the dedicated final-release measurement is one observation for its specified binary. The [initial source and measurements](measurements/felix4.json) are retained for comparison.

The shared machine was an Intel Xeon Platinum 8481C Linux guest (kernel 6.1.0-57-cloud-amd64). Each release process used one native thread in an offline, nice-10 Docker container with a one-CPU quota and 2 GiB limit. Two benchmark containers could run concurrently on the eight-vCPU guest. Rust was 1.96.0. The public archive was the only election file written. All private roles ran in the producer. Each case used fresh OS randomness and a synthetic vote pattern cycling through the choices. The meter used a monotonic clock and child user+system CPU. Each Rust process reported its own Linux VmHWM before exit. These memory readings exclude the meter, filesystem cache and other processes. The operator also checked each final file with Python's independent BLAKE2b implementation before running the public verifier. Eligibility, external authentication, a distributed deployment and private network transport were outside the benchmark.

```sh
cargo build --locked --release
/usr/bin/time -f 'wall=%e user=%U system=%S' env PQMIX_REPORT_RSS=1 ./target/release/pqmix-ppat demo 1000 example.ppat
# Retain the two pins from the successful synthetic command.
/usr/bin/time -f 'wall=%e user=%U system=%S' env PQMIX_REPORT_RSS=1 ./target/release/pqmix-ppat verify example.ppat "$PIN" "$PUBLICATION"
PQMIX_REPORT_RSS=1 ./target/release/pqmix-ppat demo 1024 max.ppat 16
```

## Producer costs and private randomness

A release example calls the same election library at the final source revision, drops public bytes into a counting sink and measures Linux per-thread scheduled CPU at the final byte of each phase. Private and public proof checks are included. Disk writes and the independent public audit are excluded. Clock quantization affects the shortest phases.

| Real ballots | Setup CPU s | Casts CPU s | Mix 1 CPU s | Mix 2 CPU s | Mix 3 CPU s | Openings CPU s | Secret stream bytes consumed |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 6 (plus two dummies) | 0.003 | 0.144 | 0.596 | 0.603 | 0.565 | 0.079 | 42,376 |
| 128 | 0.008 | 2.563 | 22.787 | 23.218 | 22.510 | 1.126 | 1,668,232 |

For 128 ballots the three mixes accounted for 94.9% of producer CPU. Casting with its checks averaged 20.0 ms per ballot and terminal opening averaged 8.8 ms. Those phases alone used 28.8 ms per ballot, versus an allowance of 6.52 ms per ballot for the full 1,000-vote workload. Browser latency and distributed working memory remain unmeasured.

```sh
cargo run --release --locked --example entropy_budget -- 128
```

With K = 3 choices, N padded wires and S switches, the producer draws 5(3n + N − n) accepted field scalars for casts, 18S for mixes, 2N for openings and two for a nondegenerate dealer pair. Its scalar sampler reads 32 bytes per attempt. A uniform attempt is accepted with probability q/2²⁵⁵, where q is the BLS scalar order. The mean is approximately 35.3322 source bytes per accepted scalar. Add 32 bytes for the session and approximately 24(N − 1) bytes for three permutations. Ignoring negligible index/key resampling and bounded aborts, the ideal model would need approximately 19.19 MB of private uniform input for 1,000 ballots and 4.20 GB for a hypothetical 100,000. These are source-byte estimates. Tape can be streamed and the OS benchmarks supply no physical entropy certification.

## Archive size and capacity

For n real ballots and K choices let N = max(2, next power of two of n). The three Beneš networks use S = 3(N/2)(2 log₂ N − 1) two-lane switches. Each switch writes two 96-byte commitments and six 32-byte field scalars. A real cast uses 96 + 64K bytes, a dummy cast uses 160 bytes and a terminal opening uses 49 bytes. The 141-byte header gives the exact archive size.

```text
141 + n(96 + 64K) + (N − n)160 + 384S + 49N
```

At 1,000 votes there are 29,184 switches. Extrapolating the format to 100,000 votes and three choices gives 131,072 padded wires, 6,488,064 switches and 2,531,610,765 public bytes. The CLI caps inputs at 1,024. A 100,000-vote run and its peak RAM have never been verified here. PPATC/Wikström offers a published whole-list comparison for the classical model. The candidate in this branch would require a different public proof, a matching private relation and new measurements. [PPATC shuffle](https://eprint.iacr.org/2020/1331)

The standalone hash-commitment example constructed, encoded, decoded and checked 1,000 commitments in 0.002129 s in a separate run of the final commitment implementation. It emitted 178,000 public bytes. This experiment measures the commitment alone. The private quorum prover, hidden shuffle and terminal opening for a post-quantum live profile remain open.

```sh
cargo run --locked --release --example hiding_commitment -- 1000
```
