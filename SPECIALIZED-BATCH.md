# A fixed-board proof for a whole mixer stage

The Rust batch predicate checks all N committed AES-GCM openings and one private permutation. One accepting bit covers the stage. Ballot, envelope and ordered board bytes retain their original encoding. The research proof has its own domain, verification policy and metadata. It requires no per-output public tags. Three legacy tag-key commitments remain in the roster. The election observer selects one proof profile for the whole board. Its default specialized-batch profile requires one strict argument per mixer stage. Historical row-receipt profiles retain their own formats. [Circuit](proof/specialized/src/batch.rs) · [Commands](proof/specialized/src/bin_helpers/batch.rs)

## Statement and admission

Let H denote SHA-384. Integers marked BE32 are four big-endian bytes. For six distinct canonical 1,568-byte ML-KEM-1024 public keys ordered by role, let ids[j]=H(key[j]). The registered roster is `H("pqmix/proof/v1/roster" || session32 || six ids || three tag commitments)`. Stages are 0, 1, 2. Each file contains exactly 1≤N≤100,000 records. Board widths from 0 through 3 are 10,044, 8,400, 6,756 and 5,112 bytes.

For board b and slot i use `H("pqmix/proof/v1/leaf" || session || b_u8 || N_BE32 || i_BE32 || H(row[i]))`. Pad to the next power of two with `H("pqmix/proof/v1/pad" || session || b_u8 || N_BE32 || i_BE32)`. Each parent is `H("pqmix/proof/v1/node" || left || right)`. Every nonterminal board must have distinct hashes of its first 1,568-byte KEM headers.

### From the raw board digest to the election pin

Let `R` be the roster digest, `B0,…,B3` the four positional Merkle roots above, and `n=BE32(N)`. The slot pin `C` binds the concatenation of the N distinct 32-byte credentials in slot order. The following expressions concatenate raw bytes. Quoted domains and phase names are ASCII, with no trailing NUL. The stage index occupies one byte.

~~~text
C              = H("pqmix/board/v1/credentials" || session32 || n || credentials)
raw("casts")   = H("pqmix/board/v1/casts" || R || n || C || B0)
raw("stage{s}") = H("pqmix/board/v1/stage" || R || n || s_u8 || B_s || B_(s+1))
raw("chain")   = H("pqmix/board/v1/chain" || R || n || C || B0 || B1 || B2 || B3)
pin(phase)     = H("pqmix/board/v1/specialized-batch-phase" || cast_id48 || batch_id48
                   || BE16(512) || BE32(len(phase)) || phase || raw(phase))
~~~

The three literal stage names are `stage0`, `stage1` and `stage2`. The standalone batch verifier takes its stage's raw digest. The enclosing board verifier requires the profile-wrapped pin for its requested phase. The `casts` pin admits the assembled cast board. Each individual cast proof can be created earlier against the authenticated slots. The roster, slots and four Merkle roots keep their original digest encodings. Full tally verification also requires the authenticated terminal root for the chosen quorum. [Raw board pins](proof/board/src/board.rs) · [Profile wrapper](proof/board/src/lib.rs) · [Credential registration](proof/election/src/pins.rs) · [Observer commands](proof/board/README.md)

**Author-recomputed from the public two-ballot record.** Starting with `registration_and_phase_pins.{roster,slots,roots,cast_circuit,batch_circuit}`, applying the equations above reproduced all five raw and all five wrapped 48-byte digests. The table abbreviates each to its first 16 hex digits. The full raw values match the two-ballot `runs[].public_pins` in the stage measurement. The full wrapped values match both `registration_and_phase_pins` in the election record and `registered_synthetic_pins` in the public replay. This cross-check starts from retained digests. The fixture operator supplied the pins. The published file fingerprints do not reconstruct the original credential or ballot bytes. [Stage measurement](evidence/kem/specialized-batch-measurements.json) · [Election fixture](evidence/kem/specialized-batch-n2.json) · [Public replay](evidence/kem/specialized-public-board-replay.json)

| Phase | Raw digest prefix | Election pin prefix |
|---|---|---|
| casts | `c9760e7a969f8fec` | `5bf73517191d152a` |
| stage0 | `81c1fa50b07fbf99` | `de4f02091536e237` |
| stage1 | `1bf049d421ccb182` | `9dc3ea3d030a768c` |
| stage2 | `e479f4fed6ede03f` | `70ee9b0b3fde8fc6` |
| chain | `af9e89ffa2ac9ba3` | `6f144afac5c07726` |

For predecessor root A and successor root B, the stage statement is `"pqmix/specialized/v1/batch-stage/ml-kem-1024/sha384/waksman" || 0x00 || session || roster || N_BE32 || s_u8 || A || B`. The argument binds `H("pqmix/specialized/proof-of-batch/v1" || 0x00 || circuit_profile_id || stage_statement)`. The trusted verifier computes the circuit profile. Filesystem capture, canonical public-key validation and the election controller are separately trusted program code outside that circuit identifier. The pins command prints reproducible candidate values. External authorities authenticate the roster, eligibility and board. Before accessing its secret key, an honest mixer must admit the authenticated predecessor, verify all prior phases, scan all headers and bind its role to that predecessor for one use. Successor admission requires the full nonterminal header scan and proof verification. This standalone command verifies an already proposed stage.

## Public key checks and immutable board files

The admission code implements the ML-KEM-1024 length and modulus checks directly. It decodes each three bytes of the first 1,536 bytes into two little-endian 12-bit values, requires each below 3,329 and permits any 32-byte rho. A boundary test compared the result against pinned RustCrypto 0.3.4 for 320 combinations spanning all four polynomials and both possible nibble positions, plus incorrect lengths. This public validation never expands the matrix or invokes the FIPS SHA3-256 encapsulation-key hash. The distinct SHA-384 roster identifiers are computed where registration requires them. These checks establish canonical encoding. Honest key generation remains an assumption. [FIPS 203 §7.2, eq. (7.1), and §4.2.1, Algorithms 5–6](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=45)

The production loader keeps each board smaller than 16 MiB in an owned byte array. For each larger public board it opens the submitted regular file without following a final-component symlink, checks its exact size and creates an independent snapshot in a fresh 0700 system temporary directory. On a supporting APFS volume it clones the opened descriptor into a separate inode. Otherwise it copies exactly the expected bytes from that descriptor with a 64 KiB buffer and checks EOF. The fallback needs disk space for the copy and a trusted disk-backed temporary directory for comparable RAM behavior. The loader reopens the private snapshot read-only, unlinks it, checks that no link remains and maps that independent inode read-only. Subsequent changes or truncation of the submitted file cannot change the mapped bytes. During a streamed copy, authentication of the two resulting frozen roots still decides whether the captured bytes match the authorized proposal. Dropping the object unmaps the bytes and closes the backing descriptor. Residency hints after hashing let the operating system reclaim pages, subject to its own policy. The complete prover and verifier use this shared loader. [Implementation](proof/specialized/io/src/storage.rs) · [Source-mutation tests](proof/specialized/io/tests/files.rs)

## Relation

In canonical input order the witness gives one private 64-byte K||R per row. Hash the public length-framed envelope context using the registered stage key ID and the row's KEM header. The circuit enforces the following.

1. `SHA-384("pqmix/committed-envelope/v1/commit" || context || K || R)` equals the row's 48-byte commitment.
2. AES-256-GCM under K, the public nonce and the context as associated data authenticates the entire 16-byte tag. Compute D=H(P) inside the circuit for the resulting plaintext P.

The verifier computes the context hash from the public header and registered role key. It computes both Merkle roots from the public boards and checks them against the authorized statement. Giving the prover an unconstrained digest D would break the link to the checked opening.

For each digest bit pair a,b and private switch s, compute `t=s AND (a XOR b)` and return `a XOR t,b XOR t`. Every switch is identity or a transposition, so every input occurs exactly once even if some plaintexts coincide. Require all 384 output bits to equal H(public output) in every fixed slot.

**Completeness.** Split each input and output pair between upper and lower subnetworks. An odd last port goes upper. For even n the last output pair connects straight to the children. The edges of any requested matching have opposite colors at paired inputs and paired outputs. Alternating cycles admit either coloring. The odd-size path allows both unpaired endpoints to go upper. In the even case fix the upper port of the last output pair. Recursing on the permutations of sizes ⌈n/2⌉ and ⌊n/2⌋ realizes every permutation on N real ports. Honest private uniform sampling uses Fisher–Yates with unbiased rejection from the OS CSPRNG. No public proof certifies how honestly a mixer's randomness was chosen. [Waksman 1968](https://doi.org/10.1145/321439.321449) · [Beauquier and Darrot 2002](https://doi.org/10.1142/S0129626402000999) · [Theorem 1, Groenland et al., p. 2](https://arxiv.org/pdf/2208.06630#page=2)

**Conditional integrity.** From a satisfying whole-stage witness its switches permute N checked openings with multiplicity. Each private plaintext digest equals its routed public output digest. Two different strings under one digest, different ordered boards under one root or distinct successful openings under one commitment would give a SHA-384 collision. Obtaining the witness from an accepted proof requires a suitable argument-of-knowledge assumption in the adversary model. The stage circuit proves consistency with committed keys. Trustee identity and consent are separate.

**Conditional anonymity.** The paper's fixed-board, two-voter swap game requires two never-exposed honest challenge voters, an honestly generated roster, an authentic one-use board, at least one permanently private mixer that samples a uniform permutation, and at most one corrupt trustee. On a genuine prefix where a corrupt stage first loses a designated honest record, the reduction stops, extracts the whole-stage witness and charges a proof or binding failure. Simulating visible proofs is a separate step in the paper's query-bounded ideal-oracle analysis. The conclusion also assumes the stated KEM and envelope properties and leakage model. Positive runs supply neither a privacy measurement nor a concrete security level for fixed SHAKE256. [Election reductions and proof model](pqmix-specialized.pdf)

## Cost at 100,000 ballots

With h=ceil(log₂ n), `W(1)=0` and `W(n)=n−1+W(ceil(n/2))+W(floor(n/2)) = n h−2^h+1`. Each unconstrained switch costs one AND and three XORs per digest bit. These counts are derived.

| Routing method | Cost at N=100,000 |
|---|---:|
| Selected arbitrary-size network | 1,568,929 switches. Moving 384-bit digests costs 602,468,736 ANDs and 1,807,406,208 XORs. Equality against the complete output list adds 38,400,000 bit comparisons. |
| Padded Beneš network | For p=131,072, 33 layers of p/2 switches use 2,162,688 switches and 830,472,192 digest-switch ANDs. Dummy outputs require constraints. |
| Padded bitonic sort of (index,digest) | p×17×18/4 = 10,027,008 comparators. Moving 17+384 bits costs 4,020,830,208 conditional-swap ANDs before comparison costs. Dummy rows require constraints. [Batcher 1968](https://doi.org/10.1145/1468075.1468121) |
| Indexed output membership, plus permutation of indices | Routing 17-bit indices costs 26,671,793 switch ANDs. The 17 conditional SHA-384 sibling orderings per output add 652,800,000 ANDs. The canonical leaf takes one compression and the 115-byte internal-node message takes two. An ordinary path per row adds 3,500,000 SHA-384 compressions and 81,600,000 bytes of private siblings. |
| Route full inner ciphertext rows | Stage widths give 105,432,028,800, 84,797,474,592 and 64,162,920,384 switch ANDs, respectively. Routing the verified SHA-384 digests preserves whole-row binding under collision resistance. |

There are `512N+W(N)` private input bits, or 52,768,929 at N=100,000. In the tested Mac build, each circuit wire occupies 32 bytes. The 384-wire digest vector occupies 1,228,800,000 bytes and switch wires occupy 50,205,728 bytes before boards, scratch and the proof backend. Routing uses one digest vector in place. The complete proof's memory also includes checked openings and the argument backend. Production preflight and route measurements appear below.

**Unimplemented alternative.** Split every 384-bit digest injectively into two limbs a,b in GF(2²⁵⁶). Compare products of `v−a−ub` for two independent field challenges u,v chosen after both multisets are fixed. Unique factorization of the monic linear factors distinguishes distinct multisets symbolically. Uniform independent evaluation misses a difference with probability at most N/2²⁵⁶. Implementing this as a noninteractive quantum proof would require an analysis of challenge generation, adversarial grinding and when the multisets become fixed. Short prefixes which happen to distinguish the published digests cannot establish membership of a privately decrypted row. [Schwartz 1980](https://doi.org/10.1145/322217.322225)

## Reproducing the measurement

Run from the repository root with absolute paths to the existing Rust fixture. Here `PUBLIC` contains registered public keys, the tag commitments and the four board files. `PRIVATE` contains the original typed private row witnesses. Supply the separately pinned `ROSTER` and `ANCHOR` for the selected stage. A verifier needs only the first directory and the argument. Low-repetition `trial-prove R` and `trial-verify R` are separate commands. The strict verifier accepts exactly 512 repetitions.

```sh
./run.sh kem specialized batch pins "$PUBLIC" 2 0
./run.sh kem specialized batch size "$PUBLIC" 2 0 "$ROSTER" "$ANCHOR"
./run.sh kem specialized batch prove "$PUBLIC" 2 0 "$ROSTER" "$ANCHOR" "$PRIVATE" stage0.proof
./run.sh kem specialized batch verify "$PUBLIC" 2 0 "$ROSTER" "$ANCHOR" stage0.proof
```

The five batch unit tests exercised all 46,233 permutations of sizes 1 through 8, an OS-generated permutation of 100,000 native indices, exact 384-bit Boolean routing, frozen-list checks, a complete genuine two-row committed-key opening and rejection of a wrong blind, tag or ordering. The native 100,000-index run did not evaluate the ciphertext circuit. Use `cargo test --release --locked --manifest-path proof/specialized/Cargo.toml --lib batch::tests::` with the documented Rust toolchain.

The final strict wire length is `205450 + 64 × (I + A)` bytes for private input bits I and AND gates A. The two-ballot fixture has I=1,025, with 1,024 opening bits and one switch. The published worksheet estimates `A(N) = N × (A₂−384)/2 + 384W(N)`. Subtract the measured two-row switch, average the remaining ANDs over two rows and then restore the exact routing cost at the target population. The three worksheet means are 9,329,341, 7,532,299.5 and 5,770,616 ANDs per row. The actual predicate starts its acceptance conjunction at constant true, and the engine folds that first AND away. Accounting for this single fold per complete stage gives an alternative estimate `A(N) = N × (A₂−384+1)/2 − 1 + 384W(N)`. The alternative adds exactly `64 × (N/2−1)` bytes per stage at even N. Both estimates use the sampled public boards, whose constants affect gate counts. The table follows the recorded worksheet. [Projection inputs and exact decimal bytes](evidence/kem/specialized-budget-diagnostic.json) · [Predicate](proof/specialized/src/batch.rs) · [Gate folding](proof/specialized/src/circuit.rs)

| Stage | Measured two-row AND count | Calculated strict proof bytes, two rows | Projected strict bytes, 100,000 rows |
|---:|---:|---:|---:|
| 0 | 18,659,066 | 1,194,451,274 | 59.75 × 10¹² |
| 1 | 15,064,983 | 964,429,962 | 48.25 × 10¹² |
| 2 | 11,541,616 | 738,934,474 | 36.97 × 10¹² |

At 100,000 ballots the worksheet totals 144,972,247,848,030 bytes for the three stages. The single-fold correction adds 49,999 ANDs, or 3,199,936 bytes per stage and leaves every displayed two-decimal TB figure unchanged. At 1,000 ballots, W=8,977 and the same worksheet gives 1,449,226,916,190 bytes across the three stages. Both totals exclude casts. Even the 1,000-ballot projection exceeds the 5.7 GiB of disk reported at the final Mac preflight. The Mac stage measurements cover one and two rows. A separate Linux run proved and publicly verified one three-row stage with a three-cycle. The largest completed fixed-board election used six ballots and all nine proofs. Its final public process returned (2,2,2) under quorum 12 after the private fixture was removed. The 1,000-ballot prover was intentionally CPU-limited. No full large proof file, verification time or peak proof memory was observed. [Disk headroom and large-run limits](evidence/kem/specialized-budget-diagnostic.json)


## Measured strict arguments

**Mac measurements.** The table covers six proofs and six public verifications using the same earlier stage executable (SHA-256 `f2b8d849…8b4a6`) on a shared Apple M1 Pro with 16 GiB RAM. Each invocation used one native thread. Prover and verifier were separate processes of the same implementation under one operator. The stage timings predate the final batch CLI and shared loader. Other proving work overlapped these samples, and the filesystem cache was warm or uncontrolled. The two populations used separately generated synthetic keys, operator-retained pins and public choices 1 + (slot mod 3). Each verifier received fixed public inputs and the proof. The columns give wall seconds / total CPU seconds / peak RSS MiB. [Exact executables, commands, timing windows and proof hashes](evidence/kem/specialized-batch-measurements.json)

| Ballots | Stage | Actual proof bytes | Prove wall / CPU / RSS | Verify wall / CPU / RSS |
|---:|---:|---:|---:|---:|
| 1 | 0 | 597,316,362 | 20.748 / 17.890 / 7.28 | 9.792 / 8.509 / 7.14 |
| 1 | 1 | 482,305,290 | 16.626 / 14.522 / 9.45 | 8.065 / 6.929 / 9.25 |
| 1 | 2 | 369,555,786 | 13.301 / 11.219 / 7.00 | 5.153 / 5.050 / 6.83 |
| 2 | 0 | 1,194,451,274 | 46.154 / 37.859 / 7.28 | 22.785 / 19.331 / 7.33 |
| 2 | 1 | 964,429,962 | 37.202 / 32.368 / 11.00 | 18.549 / 15.153 / 11.23 |
| 2 | 2 | 738,934,474 | 32.325 / 25.137 / 8.98 | 12.377 / 11.094 / 7.92 |

The maximum observed RSS across these twelve commands was 11.23 MiB. After the CLI and reader changes, a rebuilt verifier accepted the original two-ballot stage-2 proof with the same circuit identifier and statement. The repository entry point also accepted the one-ballot stage-2 proof. In a separate two-ballot stage-2 regression, the record reports rejection of a changed proof bit, a mismatched stage pin and a strict proof presented under a different repetition policy. The exact changed byte, bit position and per-check timestamps are unavailable in that record. [Refactor and entry-point replay records](evidence/kem/specialized-batch-measurements.json)

The specialized batch I/O reader opens regular files without following final-component symlinks, checks exact framing and public key encodings, and reconstructs the existing private witness only for the prover. The separate board CLI also reads authenticated files with its own regular-file helper, which permits final-component symlinks. The experimenter controls the public evidence directory and verifier binary paths. Boolean acceptance and cryptographic argument verification are separate checks. [Shared Rust input reader](proof/specialized/src/batch_io.rs)

## Measured board loading and clear routing

On 100,000 synthetic stage-zero ciphertexts, both public boards used APFS copy-on-write snapshots. The shared public loader authenticated and froze the boards in 23.688 s wall with 903,921,664 B peak RSS. A separate diagnostic called the same loader and compiled the release's Waksman network and in-place routing function bodies from source. It injected the 48-byte peeled digests computed during native fixture preparation as private wires, routed them through a clear Boolean evaluator, revealed the result and compared each digest in native Rust with SHA-384 of its public successor. The source fragment's SHA-384 matches the recorded `6257cc02db2092ec…`. The diagnostic took 43.972 s wall, 13.651 s user and 4.443 s system CPU, with 2,058,420,224 B peak RSS. The route itself took 14.803 s wall. At 1,000 rows both boards used owned byte arrays. Loading, routing and native comparison took 0.227 s wall and 33,882,112 B peak RSS. These figures cover the compiled routing functions and their harness. The per-row AES-GCM/SHA-384 opening circuit, circuit-level successor checks and proof transcript generation and verification were outside this measurement. Memory rose with population. [Route extraction](proof/specialized-bench/build.rs) · [Diagnostic and native comparison](proof/specialized-bench/src/main.rs) · [Raw commands and backing modes](evidence/kem/specialized-budget-diagnostic.json)
