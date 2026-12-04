# Specialized proof measurements

**The one-second cast target and the 2× STEP CPU budget both failed.** One native thread used 117.067 seconds to form a fresh ballot and produce its 512-repetition proof. Its independent public verifier accepted the 2,928,430,154-byte file. At 1,000 voters the first mix stage crossed twice STEP’s total measured election CPU before its first proof was complete. [Cast measurements](evidence/kem/specialized-cast-benchmark.json) · [STEP trials](evidence/kem/specialized-step-baseline.json)

All measurements use synthetic ballots on an Apple M1 Pro with 16 GiB RAM, macOS 26.6.2 and Rust 1.96.0 release binaries. The measured programs have a single worker. Other jobs, including the older two-worker zkVM prover, shared the machine. Wall time includes file I/O. CPU is user plus system time. RSS is the operating system’s per-process peak. GB/TB are decimal storage units, and MiB/GiB are binary. [Exact strict batch commands and data](evidence/kem/specialized-batch-measurements.json)

The locked Rust suites passed 97 checks, including two opt-in fixture replays. Coverage includes public-key encoding, six-encapsulation wire equivalence, symmetric primitive vectors, vote/share arithmetic, permutation routing, proof rejection, file snapshots and phase admission. [Commands and test results](evidence/kem/specialized-regressions.json)

## Verified cast and mixer measurements

| Ballots | Operation | Prove wall / CPU (s) | Verify wall / CPU (s) | Prove / verify peak RSS (MiB) | Proof bytes |
|---:|---|---:|---:|---:|---:|
| 1 | Fresh private cast | 117.067 / 98.619 | 56.738 / 45.995 | 19.89 / 18.06 | 2,928,430,154 |
| 1 | Mixer 0 | 20.748 / 17.890 | 9.792 / 8.509 | 7.28 / 7.14 | 597,316,362 |
| 1 | Mixer 1 | 16.626 / 14.522 | 8.065 / 6.929 | 9.45 / 9.25 | 482,305,290 |
| 1 | Mixer 2 | 13.301 / 11.219 | 5.153 / 5.050 | 7.00 / 6.83 | 369,555,786 |
| 2 | Mixer 0 | 46.154 / 37.859 | 22.785 / 19.331 | 7.28 / 7.33 | 1,194,451,274 |
| 2 | Mixer 1 | 37.202 / 32.368 | 18.549 / 15.153 | 11.00 / 11.23 | 964,429,962 |
| 2 | Mixer 2 | 32.325 / 25.137 | 12.377 / 11.094 | 8.98 / 7.92 | 738,934,474 |

**Verified.** Each measured proof used 512 repetitions, 64-byte private seeds and independent blinders, 48-byte public salt and 48-byte commitments. The cast verifier rebuilt its 96 public polynomials and six key hashes once from the pinned six-key roster. In one public cast-verification pass the cache serves every slot. Structural checks of the 12-bit coefficient encoding skip the FIPS key hash and matrix expansion. A new independent verifier builds its own cache. The voter's native encapsulations separately compute the public parts of FIPS 203 while constructing the ciphertext. Setup/cache construction took 0.98 ms in the cast command. Native ballot encryption took 0.77 ms. A new verifier process received only the public registration, pinned digests, public ballot, journal and proof. Repeating verification through `./run.sh kem specialized verify-cast` accepted the same proof. The voter’s witness and private role keys stay local. [Run the private cast and verifier](proof/specialized/README.md)

**Verified.** Each batch proof authenticated the opening of every predecessor, checked the GCM tags and matched every public successor to a privately routed digest. One complete strict proof covers each stage. The separate verifier takes the pinned phase, two ordered public boards and one proof. The stage measurements use already generated ciphertext boards. Native role key generation, decapsulation and input preparation occurred outside these stage timings. [Stage relation and measurement commands](SPECIALIZED-BATCH.md)

## Two-ballot election

**Verified.** Two valid cast proofs and three whole-stage proofs belonged to the same board. A public chain verifier accepted the five proofs in 147.942 wall seconds and 125.430 CPU seconds. The operator then assembled a two-trustee archive from precomputed private fixture openings. An independent election verifier received only the public files and separately retained synthetic pins. It checked the four phase pins, the five proofs and the terminal archive, and returned **[1, 1, 0]**. The full audit command reads and verifies each proof twice. It took 384.593 wall seconds, 293.094 CPU seconds and 21,446,656 bytes peak process RSS. The five proofs occupied 8,754,740,914 bytes. This fixture tests joint consistency and the public gates. A chronological controller run exercises when the private roles actually act. [Commands, public hashes and verifier outputs](evidence/kem/specialized-batch-n2.json)

The final standalone board binary also replayed the same five proofs and the four trustee openings exactly once. It recovered **[1, 1, 0]** in 184.182 wall seconds and 132.207 CPU seconds, with 18,661,376 bytes peak RSS. The public files and pins matched the original fixture throughout. [Final public verification with command and hashes](evidence/kem/specialized-public-board-replay.json)

## Chronological one-ballot election

**Verified.** A separate fresh default registration went through private casting, admission, all three one-use mixers in sequence, their admission gates and a two-trustee release. Its cast proof was 2,928,453,834 bytes, and its three stage proofs were 597,315,850, 482,306,570 and 369,557,450 bytes. All four proofs totalled 4,377,633,704 bytes. A fresh OS-sandboxed observer with the immutable public bundle and separately held synthetic pins recovered **[1, 0, 0]**. It took 180.170 seconds wall, 129.838 seconds CPU and 19,496,960 bytes peak process RSS. A second read-restricted observer using the final board and controller binaries returned the same tally and terminal digest from the same four proofs in 271.339 wall seconds and 160.185 CPU seconds. Its peak process RSS was 19,513,344 bytes. The authorization source and the separation of real election operators remain modeled. [Chronological commands, proof hashes and observer results](evidence/kem/specialized-chronological-n1.json)

## Budget checks

**Verified CPU comparison.** Three contemporary signed STEP/wbraid runs at 1,000 votes gave medians of 5.470 seconds wall, 3.745 seconds CPU and 17.20 MiB RSS. These include signed Naor–Yung ballot processing, three shuffle proofs, the cosigners’ verification and three-of-three threshold decryption. The specialized KEM payload recovers with two of three trustees and has canonical cast proofs. In a separate 1,000-row test of the specialized first mixer, 10.964 CPU seconds elapsed inside the real strict prover before the intentional CPU cutoff. Even this incomplete phase exceeds the 7.490-second allowance, before charging verification or the other two mixers. Its incomplete output was never counted as a proof. The smaller two-ballot test in the table completed all six proving and verification processes and used 140.942 CPU seconds. [Matched STEP measurements](evidence/kem/specialized-step-baseline.json)

**Verified RAM checks.** The production reader now keeps large public boards in read-only, private file-backed snapshots. We ran it at 1,000 and 100,000 ballots, recomputed both positional roots, checked every nonterminal header, and routed the genuine opened-record digests through the production in-place permutation with the clear Boolean evaluator. Each result matched every successor. On the same Mac, peak RSS rose from **33,882,112 to 2,058,420,224 bytes**. Wall times were 0.227 and 43.972 seconds. The 100,000-row run used 1,568,929 private switches. This test omitted the full per-row Boolean GCM/opening computation and proof serialization. The measured stages fit 4 GB, memory grew with the list size, and peak RAM for a complete 100,000-ballot proof and its verifier is **unverified**. The earlier ordinary heap-backed freeze stopped under critical system pressure. A separate read-only mapping experiment reached 1,922,269,184 bytes. [Raw operations, pressure stops and memory measurements](evidence/kem/specialized-budget-diagnostic.json) · [Runnable Rust benchmark](proof/specialized-bench/README.md)

**Derived storage.** The wire encoding is `138 + 401r + ceil(r/8) × (I + A)` bytes for repetitions `r`, private inputs `I` and actual AND-gate count `A`. At 512 repetitions every input or AND adds 64 public bytes. At 100,000 votes there are exactly 1,568,929 private switches per whole-stage network. Scaling the observed two-row opening circuits by row count and substituting the exact larger routing cost projects roughly **59.75 TB, 48.25 TB and 36.97 TB** for the three public proofs. These values are projections for the sampled gate mix; the public data can change constant folding. Including all 100,000 casts projects about 437.8 TB for one copy of the public proofs. Proof storage alone gives no peak RAM bound. [Formula and assumptions](SPECIALIZED-BATCH.md) · [Codec](proof/specialized/ARGUMENT.md)

**Security model.** The paper proves query-bounded knowledge soundness and proof-transcript privacy in a domain-separated quantum random-oracle model and gives the conditional two-voter swap and tally reductions. Authentic single-use boards, honest independent role key generation, at least one permanently private honest mixer and the specified post-quantum envelope primitive assumptions remain necessary. The implementation uses fixed SHAKE256. The paper assigns no unconditional bit rating to that instantiation or to an election. [Specialized paper](pqmix-specialized.pdf) · [Proof and code mapping](SPECIALIZED-PROOF-ANALYSIS.md)

## Reproduce the numerical bounds

The Rust example evaluates the equations in the paper at both quantum query budgets. From the repository root the following command needs only the pinned Rust toolchain.

```sh
OUT=$(mktemp -d)
rustc +1.96.0 --edition 2021 proof/specialized/examples/security_bounds.rs -o "$OUT/security-bounds"
"$OUT/security-bounds"
```

| log₂ oracle queries | log₂ one-proof extraction error | log₂ joint extraction error | log₂ proof simulation gap per endpoint |
|---:|---:|---:|---:|
| 40 | −215.179 | −198.569 | −155.390 |
| 64 | −167.177 | −150.568 | −143.390 |

These values use 100,000 ballots and at most 100,003 honest proofs. Salt reuse is charged separately. The KEM, authenticated encryption, key and board assumptions also have separate terms in the election theorems. [Rust calculation](proof/specialized/examples/security_bounds.rs)

**Derived cost of doubling repetitions.** Substituting 1,024 in the encoder formula for the measured cast would give 5,856,860,170 bytes. The number of 64-repetition network evaluations would double. Fixed preprocessing and operating-system costs do not have that scaling guarantee. The released verifier requires 512 repetitions and its generic codec caps the count at 768. No 1,024-repetition implementation or timing was used in this comparison.
