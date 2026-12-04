# Performance on felix4

The initial measurements below used the pre-publication-checkpoint CLI with a single authenticated input pin. The later CLI also hashes and checks the complete publication. The proof encodings are identical. The operator ran the native release CLI on one shared Linux x86-64 machine, with a one-CPU Docker quota, a 2 GiB container limit, nice 10 and a single-threaded process per phase. Rust was 1.96.0. Each row used fresh OS randomness. Each verification ran in a new process with a separately retained synthetic pin. No network was available to either process. The public archive was the only election file written. All private roles ran in one process.

| Real votes | Padded wires | Archive bytes | Create and internal checks, wall / CPU s | Separate public check, wall / CPU s | Producer / verifier peak RSS, bytes |
|---:|---:|---:|---:|---:|---:|
| 1 | 2 | 1,839 | 0.127 / 0.108 | 0.038 / 0.034 | 2,924,544 / 2,560,000 |
| 3 | 4 | 8,273 | 0.507 / 0.498 | 0.117 / 0.115 | 2,953,216 / 2,625,536 |
| 8 | 8 | 25,877 | 1.551 / 1.497 | 0.303 / 0.303 | 2,957,312 / 2,670,592 |
| 32 | 32 | 176,813 | 9.710 / 9.660 | 2.070 / 2.060 | 2,945,024 / 2,510,848 |
| 128 | 128 | 1,001,741 | 54.940 / 54.674 | 12.494 / 12.356 | 2,994,176 / 2,899,968 |

Elapsed time was measured around each child. CPU is the child's user plus system time from wait4. Peak RSS is Linux VmHWM read by the measured process just before exit with `PQMIX_REPORT_RSS=1`. It excludes filesystem cache, the meter, the build, other processes and a distributed deployment. Measurements are single runs. The producer performs every private and public proof check. The second public audit repeats the public checks. The initial deterministic vote pattern cycles through 1, 2 and 3.

```sh
cargo build --release --locked
PQMIX_REPORT_RSS=1 ./target/release/pqmix-ppat demo 128 archive.bin
PQMIX_REPORT_RSS=1 ./target/release/pqmix-ppat verify archive.bin "$PIN" "$PUBLICATION"
```

For n real ballots, K choices and N = max(2, next power of two of n), there are 3 (N / 2) (2 log₂ N − 1) two-way switches. Every switch writes two 96-byte commitments and six 32-byte scalars. The header is 141 bytes. A real cast is 96 + 64 K bytes, a dummy cast is 160 bytes and a final opening is 49 bytes. The exact archive size is:

```text
141 + n (96 + 64 K) + (N − n) 160 + 384 × 3 (N / 2) (2 log₂ N − 1) + 49 N
```

At K = 3 the 1,000-ballot board has 1,024 wires and 29,184 switches. At 100,000 it would have 131,072 wires and 6,488,064 switches. The CLI caps n at 1,024. Values beyond that cap are geometry projections only. CPU grows with the number of switches. A linear-size PPATC/Wikström shuffle is a published alternative for complex ballots; transferring its proof and constants to this PPATS construction would require fresh analysis and implementation. [Gjøsteen, Haines and Solberg](https://eprint.iacr.org/2020/1331)

On this host the previously measured three-trustee STEP fixture used 3.260 CPU seconds for 1,000 votes with its internal checks. It used Ristretto and a three-of-three release. Our 128-ballot producer alone already exceeded twice that full 1,000-ballot baseline. These results support a small-memory reference implementation and expose a substantial CPU gap for a STEP replacement. The earlier ML-KEM research branch used a different live-security model and a different proof system. [Earlier measurements](https://github.com/Findeton/pqmix/blob/bf46270a7fdee98a985e4e04e16aa5a2deec6387fedc40bf1729026a09e1af2a/SPECIALIZED-RESULTS.md)

The independent hash-based commitment example constructed and checked 1,000 openings in 0.001646 s (one run), yielding 178,000 public bytes. This excludes every shuffle, cast proof, threshold release and final tally.
