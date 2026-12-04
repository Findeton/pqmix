# Specialized proof measurements

**The one-second cast target and the 2× STEP CPU budget both failed on the Mac.** One native thread took 117.067 seconds to create a fresh ballot and its 512-repetition proof. A separate public verifier accepted the 2,928,430,154-byte file. At 1,000 voters, stage-zero proving alone used more than twice the median CPU time of the signed STEP election before producing a proof. The largest fully verified election used two ballots. A separate three-ballot run verified one complete mixer stage. [Cast measurements](evidence/kem/specialized-cast-benchmark.json) · [STEP trials](evidence/kem/specialized-step-baseline.json)

The original measurements used synthetic ballots on one Apple M1 Pro (MacBookPro18,3) with 16 GiB RAM, macOS 26.6.2 and Rust 1.96.0 release builds. Each timed cryptographic worker used one thread. One operator ran the provers and public verifiers as separate processes of the same implementation and retained the synthetic pins. The Mac also ran an older two-worker zkVM prover. The fresh cast started at 12:36:34 UTC during the two-ballot stage samples (12:36:22–12:39:26 UTC). These wall times are overlapping observations on a shared host. CPU means user plus system time, and RSS is the per-process peak. Wall time includes file I/O. GB/TB are decimal and MiB/GiB are binary. [Cast timing](evidence/kem/specialized-cast-benchmark.json) · [Stage timing and machine identity](evidence/kem/specialized-batch-measurements.json)

The locked Rust suites passed 97 checks, including two opt-in fixture replays. Coverage includes public-key encoding, six-encapsulation wire equivalence, symmetric primitive vectors, vote/share arithmetic, permutation routing, proof rejection, file snapshots and phase admission. [Commands and test results](evidence/kem/specialized-regressions.json)

## Mac cast and mixer measurements

| Ballots | Operation | Prove wall / CPU (s) | Verify wall / CPU (s) | Prove / verify peak RSS (MiB) | Proof bytes |
|---:|---|---:|---:|---:|---:|
| 1 | Fresh private cast | 117.067 / 98.619 | 56.738 / 45.995 | 19.89 / 18.06 | 2,928,430,154 |
| 1 | Mixer 0 | 20.748 / 17.890 | 9.792 / 8.509 | 7.28 / 7.14 | 597,316,362 |
| 1 | Mixer 1 | 16.626 / 14.522 | 8.065 / 6.929 | 9.45 / 9.25 | 482,305,290 |
| 1 | Mixer 2 | 13.301 / 11.219 | 5.153 / 5.050 | 7.00 / 6.83 | 369,555,786 |
| 2 | Mixer 0 | 46.154 / 37.859 | 22.785 / 19.331 | 7.28 / 7.33 | 1,194,451,274 |
| 2 | Mixer 1 | 37.202 / 32.368 | 18.549 / 15.153 | 11.00 / 11.23 | 964,429,962 |
| 2 | Mixer 2 | 32.325 / 25.137 | 12.377 / 11.094 | 8.98 / 7.92 | 738,934,474 |

**Verified on the cast fixture.** The timed prover reported 512 repetitions, 0.98 ms for cache construction and 0.77 ms for native ballot encryption. A separate verifier received the public registration, pinned digests, ballot, journal and proof. Verification through `./run.sh kem specialized verify-cast` accepted the same proof. In the Rust implementation each verifier builds a cache of 96 public matrix polynomials and six public-key hashes once per roster and reuses it across the slots in a pass. The structural 12-bit coefficient checks omit matrix expansion and the FIPS key hash. Voter-side native encapsulation computes the public parts of FIPS 203 separately. The proof codec uses 64-byte tape seeds and view blinders, a 48-byte public salt and 48-byte commitments. Independent private randomness is a construction assumption. [Cast record](evidence/kem/specialized-cast-benchmark.json) · [Cast and verifier entry points](proof/specialized/README.md)

**Verified on the fixture.** Public-only verifier processes accepted one strict proof for each of three stages at N=1 and N=2. At N=1 the permutation has no switches, and at N=2 it has one. The circuit source constrains committed predecessor openings, GCM tags and a permutation of digests onto every public successor. Those implications for an arbitrary accepted proof require the proof-system and hash assumptions. The Mac stage timings used an earlier CLI build and precomputed ciphertext boards. The later shared loader and repository entry point were checked by replay. Native key generation, decapsulation and fixture preparation were outside the stage timings. [Stage relation, executable identities and replay](SPECIALIZED-BATCH.md)

## Linux measurements

A separate three-row stage on the revised Linux verifier moved all three inputs. The 1,791,611,530-byte R512 proof took 104.2 seconds to generate and 47.3 seconds to verify on one full logical CPU. Its separate one-repetition diagnostic passed the trial verifier and was rejected by the strict verifier. This check covered one mixer stage. The largest completed election remained the two-ballot fixture. [Paper, measurements section](pqmix-specialized.pdf)

These are second-host measurements by the same operator. The prover and public observer ran as separate processes of the Rust implementation.

A fresh cast on a shared Intel Xeon Platinum 8481C took **172.197 seconds wall and 167.975 seconds CPU**. The host exposed eight logical CPUs. The benchmark used one full logical CPU and compilation used up to two. An independent verifier accepted the 2,928,466,058-byte proof in **79.311 seconds wall and 77.926 seconds CPU**. Peak process RSS was 38,068,224 bytes for the launcher and its cast, and 14,049,280 bytes for verification.

On a separate precomputed fixture the cast and three mixer proofs totalled 4,377,591,208 bytes. The public gate verified the chain before terminal packaging. After private fixture removal, an independent public observer checked both passes and recovered **[1, 0, 0]** in 243.977 wall seconds. The temporary proof and build files were then removed. [Linux replay in the paper, §6](pqmix-specialized.pdf)

Linux authentication and digest routing peaked at **33,542,144 bytes** at 1,000 ballots and **2,132,373,504 bytes** at 100,000. Every routed digest matched. These runs omitted the full opening circuit and proof transcripts. At 1,000 inputs a strict stage-zero prover consumed 15.90 CPU seconds after entry before its controlled stop in the first commit pass. The matched STEP comparison below uses the Mac runs. [Linux measurements in the paper, §6](pqmix-specialized.pdf)

## Two-ballot election

**Verified on one retrospective board.** The fixture generator produced both ballots, all four ordered boards, the witnesses and potential trustee openings in advance. A public chain verifier accepted the two cast proofs and three stage proofs in 147.942 wall seconds and 125.430 CPU seconds. The operator then packaged the selected two trustees' openings per row. That ordering records the operator's procedure. It supplies no evidence that the controller prevented earlier access to those precomputed openings, and the retained record gives no separate timestamps for the pre-opening gate and packaging step. A separate process using public files and retained synthetic pins verified the policies, five proofs and terminal archive, returning **[1, 1, 0]**. This audit reads each proof twice and took 384.593 wall seconds, 293.094 CPU seconds and 21,446,656 bytes peak process RSS. The five proofs occupied 8,754,740,914 bytes. [Public hashes, verifier outputs and measured scope](evidence/kem/specialized-batch-n2.json) · [Recomputed raw and wrapped pins](SPECIALIZED-BATCH.md#from-the-raw-board-digest-to-the-election-pin)

A subsequent standalone board binary replayed the five proofs and four trustee openings once, returning **[1, 1, 0]** in 184.182 wall seconds and 132.207 CPU seconds, with 18,661,376 bytes peak RSS. The input files and synthetic pins matched the earlier fixture. This warm-storage replay ran from 13:11:33–13:14:37 UTC while the one-ballot controller was in its release command (13:11:15–13:15:39 UTC). [Standalone verification](evidence/kem/specialized-public-board-replay.json) · [Controller timeline](evidence/kem/specialized-chronological-n1.json)

## Chronological one-ballot election

**Verified under the test controller.** A fresh registration went through casting, admission, all three one-use mixers and their admission gates, then a two-trustee release. The harness checked each operation's prerequisites as it advanced. The cast proof was 2,928,453,834 bytes, and the three stage proofs were 597,315,850, 482,306,570 and 369,557,450 bytes. All four proofs totalled 4,377,633,704 bytes. A read-restricted observer process using the public bundle and separately retained synthetic pins recovered **[1, 0, 0]**. It took 180.170 seconds wall, 129.838 seconds CPU and 19,496,960 bytes peak RSS. A second read-restricted observer using later board and controller builds returned the same tally and terminal digest in 271.339 wall seconds and 160.185 CPU seconds, with 19,513,344 bytes peak RSS. All roles shared the test operator and host. One ballot exercises controller ordering and cannot instantiate a two-voter swap experiment. [Chronological commands, controls, proof hashes and observer results](evidence/kem/specialized-chronological-n1.json)

## Budget checks

**Verified CPU comparison.** Three signed 1,000-ballot STEP/wbraid runs on the same Mac gave medians of 5.470 seconds wall, 3.745 seconds CPU and 17.20 MiB RSS. The one-thread positive fixture used an in-memory board, one Ristretto point per ballot and three co-located trustee-mixers with a 3-of-3 decryption quorum. Timing included DKG, signed Naor–Yung casts and checks, three shuffle proofs, the other two trustees' endorsements of each mix, and checked threshold decryption. Six full shuffle verifications follow from the signed positive-path source. The harness did not instrument that call count or time a separate external observer. The pqmix study uses two-of-three payload reconstruction and distinct mixer and trustee roles. Its incomplete first-stage 1,000-row run consumed 10.964 CPU seconds after the first commit evaluation began and stopped at the CPU limit without a proof. There is no recorded final byte offset for its anonymous scratch file. This exceeds 2 × 3.745 = 7.490 seconds before charging the remaining stages or any verification. The complete six two-ballot stage commands in the table used 140.942 CPU seconds in total. [Matched STEP measurements and source coverage](evidence/kem/specialized-step-baseline.json) · [CPU cutoff](evidence/kem/specialized-budget-diagnostic.json)

**Verified RAM checks.** The diagnostic used the shared public snapshot loader at 1,000 and 100,000 synthetic ballots. It recomputed both positional roots, checked every nonterminal header, supplied precomputed native opening digests to the clear Boolean evaluator, and ran the in-place permutation compiled from the release source. It revealed each routed digest for native comparison with its public successor. All comparisons matched. Mac peak RSS rose from **33,882,112 to 2,058,420,224 bytes**, with elapsed times of 0.227 and 43.972 seconds. The larger route used 1,568,929 switches. The measurements omit the opening circuit, the circuit's successor equality constraints and full argument generation and verification. These measured operations fit 4 GB. Complete proof RAM at 100,000 ballots and flat memory across sizes remain unverified. An earlier heap-backed attempt exited with status 75. Its shared diagnostic covered either critical system pressure or an unavailable pressure sample, so the retained record cannot distinguish the reason. A separate read-only mapping experiment reached 1,922,269,184 bytes. [Raw measurements and guard behavior](evidence/kem/specialized-budget-diagnostic.json) · [Runnable diagnostic](proof/specialized-bench/README.md)

**Derived storage.** The wire encoding is `138 + 401r + ceil(r/8) × (I + A)` bytes for repetitions r, private inputs I and actual AND count A. At 512 repetitions each input or AND adds 64 bytes. At 100,000 ballots the exact routing topology has 1,568,929 switches. Averaging the two-row fixture's non-routing gate counts and adding the exact routing cost projects **59.75 TB, 48.25 TB and 36.97 TB** for the three stage proofs, or roughly 437.8 TB including all 100,000 casts and one copy of every proof. Public constants can change the gate counts. At 1,000 ballots the three stage files alone project to 1.449 TB, above the 5.7 GiB available at the final Mac preflight. No complete strict proof or verification was measured at either large size. The encoder and these disk projections do not establish prover or verifier peak RAM. [Worksheet, gate-fold correction and assumptions](SPECIALIZED-BATCH.md) · [Codec](proof/specialized/ARGUMENT.md)

**Security model.** The paper derives query-bounded knowledge soundness and proof-transcript privacy in its domain-separated quantum random-oracle model. The two-voter swap and tally conclusions also require their stated KEM, symmetric primitive, authentication, role and leakage assumptions. In the swap game, the challenge voters' secrets remain private, one permanently honest mixer shuffles uniformly, at most one of the three trustees is corrupt and all role keys are generated honestly and independently. A successful synthetic replay measures functional agreement. The ideal-model result gives no concrete security level for the fixed SHAKE256 implementation and does not certify an election. [Specialized paper](pqmix-specialized.pdf) · [Proof and code mapping](SPECIALIZED-PROOF-ANALYSIS.md)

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
