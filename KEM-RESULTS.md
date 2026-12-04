# ML-KEM mixnet measurements

The new specialized cast and whole-stage proofs have separate measurements, including cryptographic verification. [Specialized results](SPECIALIZED-RESULTS.md)

**Measured.** On an Apple M1 Pro with 16 GiB RAM, the Rust transport encrypted, mixed and opened 100,000 synthetic ballots in **208.815 seconds** at **12.98 MiB peak RSS**. A separate Rust terminal verifier took **2.632 seconds** at **1.73 MiB**. A complete public election additionally requires one cast receipt and three mixer-row receipts per ballot. The measured native cast prover already exceeded the one-second budget before a single receipt was available. [Transport run](evidence/kem/rust-demo-100000.json) · [Terminal verification](evidence/kem/rust-verify-100000.json) · [Proof run](proof/evidence/prover-launch.txt)

## Rust transport and fixed-board verification

**Measured.** All entries used release binaries on the same Mac under macOS 26.6.2. The sequential transport drew fresh cryptographic coins, generated six envelopes per cast, checked the complete input for duplicate KEM headers before each mix, pinned and rechecked each full input row, privately shuffled the whole board three times and opened the terminal list with trustees 1 and 2. A separate process checked that archive against its fixed root. In these synthetic timings the producing process supplied that root. Independent authentication is an assumption in the paper.

| Ballots | Measured process | Wall s | User CPU s | System CPU s | Peak RSS MiB |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1,000 | Transport and pair-12 opening | 1.788 | 1.37 | 0.06 | 2.53 |
| 1,000 | Terminal verifier | 0.031 | 0.02 | 0.00 | 1.77 |
| 1,000 | Four-board structural scan | 0.304 | 0.070 | 0.006 | 2.45 |
| 100,000 | Transport and pair-12 opening | 208.815 | 140.07 | 8.39 | 12.98 |
| 100,000 | Terminal verifier | 2.632 | 2.35 | 0.11 | 1.73 |
| 100,000 | Four-board structural scan | 9.054 | 7.168 | 0.934 | 24.58 |

The two transport runs recovered counts `[334,333,333]` and `[33334,33333,33333]`. The terminal verifier checked the two disclosed commitment-bound keys and reconstructed all 30-byte labels. The underlying system timer reports its CPU fields to hundredths of a second. Each timing is one run on a shared machine. Compiler time is excluded. [1,000-ballot producer](evidence/kem/rust-demo-1000.json) · [1,000-ballot verifier](evidence/kem/rust-verify-1000.json) · [100,000-ballot producer](evidence/kem/rust-demo-100000.json) · [100,000-ballot verifier](evidence/kem/rust-verify-100000.json)

The structural scans read four genuine Rust-generated ordered ciphertext boards. They validated framing, registration data, positional roots and KEM-header uniqueness on each nonterminal board. The 100,000-ballot scan inspected **3,031,200,000 ciphertext bytes**. Fixture creation finished before timing, the file cache was unflushed, and independent proving ran concurrently. The scan certified zero receipts and opened zero votes. Independent regenerations with the published seeds reproduced all six candidate pins at both sizes. The measured generator, observer and process meter were held fixed by fingerprint across both final runs. A real observer needs externally authenticated pins. Process RSS increased with population in both transport and inspection. The large inspector’s measured physical footprint was 33.34 MiB. [Small scan](evidence/kem/rust-board-inspect-1000.json) · [Large scan](evidence/kem/rust-board-inspect-100000.json) · [Independent observer checks](evidence/kem/rust-board-conformance.json)

**Measured internal elapsed time.** The casting column includes sharing and all six encapsulations. Mixer columns include input checks, disk permutation and authenticated decryption. Opening includes deriving both trustees’ ephemeral keys, constructing and verifying the terminal archive. The enclosing process also performs setup and other work.

| Ballots | Cast s | Mixer 1 s | Mixer 2 s | Mixer 3 s | Opening s |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 0.854 | 0.232 | 0.271 | 0.173 | 0.252 |
| 100,000 | 76.697 | 41.112 | 36.256 | 21.867 | 32.667 |

**Derived and checked.** The four boards use 10,044, 8,400, 6,756 and 5,112 bytes per ballot. The largest successive pair consumes `(10044 + 8400) × N` bytes on disk, or 1,844,400,000 bytes at 100,000 ballots. The terminal archive occupies `335 + (5112 + 128) × N` bytes. The measured lengths were 5,240,335 and 524,000,335 bytes. A memory-backed temporary directory can charge these files to the host outside process RSS.

## Guest execution and cryptographic proof production

**Measured.** The Rust build and an independent rebuild obtained the same 293,152-byte combined guest and RISC Zero image ID `7baf495c5cb9e81dcba4266f091f7a4df9b0b1646b39eb59661c978b50585eb3`. The public-verifier policy checks a direct, nonempty Poseidon2 composite receipt against that image and the exact public journal, with development mode disabled. The resource measurements below used the normal Rust guest host and Rust process meter. [Image reproduction](proof/evidence/image-reproduction.txt) · [Complete Rust commands and output](proof/evidence/rust-tools-transcript.txt)

| Statement executed | Witness B | Journal B | User cycles | Segments | Wall s | User CPU s | System CPU s | Peak RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Full six-encapsulation cast | 9,983 | 173 | 31,871,078 | 150 | 0.665 | 0.661 | 0.039 | 48.89 |
| First mixer row at 100,000 positions | 12,290 | 290 | 5,759,068 | 28 | 0.257 | 0.162 | 0.030 | 48.36 |

Both honest executions matched their independently constructed public journals byte for byte. An invalid vote and a truncated mixer witness were rejected. Preparing the large-row sample generated 100,000 genuine full casts and their first permuted peels, checked both boards for duplicate KEM headers, and retained two 17-sibling paths to output slot 45,678. That separate native preparation took 141.66 s wall, 110.64 s user CPU, 1.67 s system CPU and 36.125 MiB peak RSS. [Inputs and rejection evidence](proof/evidence/guest-input-checks.json) · [Large-row preparation](evidence/kem/row-100000-preparation.time)

**Measured cutoff, 4 December 2026 at 11:21 UTC.** The real two-worker CPU cast prover had run for 90 minutes without generating a verified cast or mixer-row receipt. The independent large-row proof was queued. At this cutoff the guest executor had matched the expected journals and the verifier had rejected unsupported inputs. The verifier’s acceptance path on a genuine receipt for this guest remained unverified. Execution time and proof-generation time are separate measurements. A completed full-election verification requires four genuine receipts even at one ballot. [Run and machine record](proof/evidence/README.md)

**Measured trace study.** Two Rust reruns using the three dedicated public synthetic seeds generated the same 89,350-byte CSV across 144 distinct expected journals. The observed padded segment shape was constant within a public role. Private host cycle totals depended on the input and output positions in all 108 mixer rows. The pinned honest prover records a configured threshold in the public shutdown field. The joint public distribution of serialized receipts and boundary-state commitments remains an open proof obligation. These trace runs produced zero receipts. [Full numerical results](evidence/kem/trace-study.md) · [Rust replay record](evidence/kem/trace-study-rust.json)

**Derived.** Verifying every cast and each of the three permutations requires `4 × N` receipts, or 4,000 at 1,000 votes and 400,000 at 100,000 votes. Whole-election proof bytes, production time, verification time and maximum RAM at those sizes remain unmeasured. The resources observed for native transport and structural inspection are under 4 GB. Flat memory across all roles and the 2× full-protocol CPU budget have yet to be demonstrated. The native cast-proving run exceeded the one-second limit on these hardware and parameters. Browser proving was not measured.

## Comparison with the current Step mixnet

**Previously measured on the same Mac.** Three synthetic, signed wbraid runs with 1,000 single-ciphertext Ristretto ballots, three mixers, three trustees and a three-of-three release gave a median of **2.632 seconds wall**, **2.374 seconds combined CPU** and **17.09 MiB peak RSS**. Those runs included the upstream cryptographic board proofs. The Rust KEM transport took **1.788 seconds** and **2.53 MiB** for native envelope and terminal processing, with two-of-three payload recovery. Its cast and shuffle receipt costs are additional. A speed ratio for the two complete protocols cannot be inferred from these runs. The Step checkout and live voting systems were untouched by this release. [Recorded wbraid commands, trials and source identities](evidence/kem/wbraid-1000.json)

## Clean release check

**Verified.** A fresh archive of published commit `67ccb099` built offline with Rust 1.96.0, a preloaded dependency registry and empty Cargo build targets. The root command ran the eight-ballot demo, checked the fixed terminal vector, built both public-verification and election commands, generated and inspected a two-ballot diagnostic board, then registered and stopped a fresh two-slot election. Test guards rejected any attempted invocation of Go, gofmt, Python or Python 3. All eight operations succeeded with zero guard invocations. The complete published Git tree contained zero Go or Python source files. [Recorded release check](evidence/kem/rust-published-release-check.json)

## Reproduce

From the repository root, use the normal commands below. The longer experiments accept a fresh output directory and enough disk for their real synthetic boards. A public 100,000-ballot scan needs about 3.04 GB for its fixture in addition to process memory and workspace. The protocol, verifier, fixture and measurement programs are Rust.

```sh
./run.sh kem binaries
./run.sh kem demo -n 1000 -kem mlkem1024 -quorum 12 -out terminal-1000.pqmx
./run.sh kem verify -in testdata/terminal-mlkem1024-n1.pqmx \
  -root "$(cat testdata/terminal-mlkem1024-n1.root)"
```

The component instructions include the exact process-meter, positive-path and strict release commands. [Transport benchmark and tests](kem/README.md) · [Board benchmark](proof/board/README.md) · [Proof build and profiling](proof/README.md) · [Receipt-gated election](proof/election/README.md) · [Rule-to-code mapping](PROTOCOL-CONFORMANCE.md)
