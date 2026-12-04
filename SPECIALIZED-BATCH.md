# A fixed-board proof for a whole mixer stage

The Rust batch predicate checks all N committed AES-GCM openings and one private permutation. One accepting bit covers the stage. Ballot, envelope and ordered board bytes retain their original encoding. The research proof has its own domain, verification policy and metadata. It requires no per-output public tags. Three legacy tag-key commitments remain in the roster. The election observer selects one proof profile for the whole board. Its default specialized-batch profile requires one strict argument per mixer stage. Historical row-receipt profiles retain their own formats. [Circuit](proof/specialized/src/batch.rs) · [Commands](proof/specialized/src/bin_helpers/batch.rs)

## Statement and admission

Let H denote SHA-384. Integers marked BE32 are four big-endian bytes. For six distinct canonical 1,568-byte ML-KEM-1024 public keys ordered by role, let ids[j]=H(key[j]). The registered roster is `H("pqmix/proof/v1/roster" || session32 || six ids || three tag commitments)`. Stages are 0, 1, 2. Each file contains exactly 1≤N≤100,000 records. Board widths from 0 through 3 are 10,044, 8,400, 6,756 and 5,112 bytes.

For board b and slot i use `H("pqmix/proof/v1/leaf" || session || b_u8 || N_BE32 || i_BE32 || H(row[i]))`. Pad to the next power of two with `H("pqmix/proof/v1/pad" || session || b_u8 || N_BE32 || i_BE32)`. Each parent is `H("pqmix/proof/v1/node" || left || right)`. For predecessor root A and successor root B, the standalone batch command verifies the independent raw stage pin `H("pqmix/board/v1/stage" || roster || N_BE32 || s_u8 || A || B)`. Both complete nonterminal lists must have distinct hashes of their first 1,568-byte KEM headers.

The enclosing election authenticates profile-specific phase pins. For phase name `stage0`, `stage1` or `stage2`, its default profile wraps the raw stage pin in `H("pqmix/board/v1/specialized-batch-phase" || cast_circuit_id || batch_circuit_id || 512_BE16 || phase_name_length_BE32 || phase_name || raw_stage_pin)`. For a full-chain check, the observer authenticates the corresponding profile-specific chain pin, then derives each raw stage pin from the fixed roots. [Profile dispatch](proof/board/src/lib.rs) · [Observer commands](proof/board/README.md)

The stage statement is `"pqmix/specialized/v1/batch-stage/ml-kem-1024/sha384/waksman" || 0x00 || session || roster || N_BE32 || s_u8 || A || B`. The argument binds `H("pqmix/specialized/proof-of-batch/v1" || 0x00 || circuit_profile_id || stage_statement)`. The trusted verifier computes the circuit profile. Filesystem capture, canonical public-key validation and the election controller are separately trusted program code outside that circuit identifier. The pins command prints reproducible candidate values. External authorities authenticate the roster, eligibility and board. Before accessing its secret key, an honest mixer must admit the authenticated predecessor, verify all prior phases, scan all headers and bind its role to that predecessor for one use. Successor admission requires the full nonterminal header scan and proof verification. This standalone command verifies an already proposed stage.

## Public key checks and immutable board files

The admission code implements the ML-KEM-1024 length and modulus checks directly. It decodes each three bytes of the first 1,536 bytes into two little-endian 12-bit values, requires each below 3,329 and permits any 32-byte rho. A boundary test compared the result against pinned RustCrypto 0.3.4 for 320 combinations spanning all four polynomials and both possible nibble positions, plus incorrect lengths. This public validation never expands the matrix or invokes the FIPS SHA3-256 encapsulation-key hash. The distinct SHA-384 roster identifiers are computed where registration requires them. These checks establish canonical encoding. Honest key generation remains an assumption. [FIPS 203 §7.2, eq. (7.1), and §4.2.1, Algorithms 5–6](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=45)

The production loader keeps each board smaller than 16 MiB in an owned byte array. For each larger public board it opens the submitted regular file without following a final-component symlink, checks its exact size and creates an independent snapshot in a fresh 0700 system temporary directory. On a supporting APFS volume it clones the opened descriptor into a separate inode. Otherwise it copies exactly the expected bytes from that descriptor with a 64 KiB buffer and checks EOF. The fallback needs disk space for the copy and a trusted disk-backed temporary directory for comparable RAM behavior. The loader reopens the private snapshot read-only, unlinks it, checks that no link remains and maps that independent inode read-only. Subsequent changes or truncation of the submitted file cannot change the mapped bytes. During a streamed copy, authentication of the two resulting frozen roots still decides whether the captured bytes match the authorized proposal. Dropping the object unmaps the bytes and closes the backing descriptor. Residency hints after hashing let the operating system reclaim pages, subject to its own policy. The complete prover and verifier use this shared loader. [Implementation](proof/specialized/io/src/storage.rs) · [Source-mutation tests](proof/specialized/io/tests/files.rs)

## Relation

In canonical input order the witness gives one private 64-byte K||R per row. Hash the public length-framed envelope context using the registered stage key ID and the row's KEM header. The circuit enforces the following.

1. `SHA-384("pqmix/committed-envelope/v1/commit" || context || K || R)` equals the row's 48-byte commitment.
2. AES-256-GCM under K, the public nonce and the context as associated data authenticates the entire 16-byte tag. Compute D=H(P) inside the circuit for the resulting plaintext P.

The public verifier can hash the context and Merkle roots outside the circuit because their inputs are public and bound by the authenticated statement. Giving the prover an unconstrained digest D would break the link to the checked opening.

For each digest bit pair a,b and private switch s, compute `t=s AND (a XOR b)` and return `a XOR t,b XOR t`. Every switch is identity or a transposition, so every input occurs exactly once even if some plaintexts coincide. Require all 384 output bits to equal H(public output) in every fixed slot.

**Completeness.** Split each input and output pair between upper and lower subnetworks. An odd last port goes upper. For even n the last output pair connects straight to the children. The edges of any requested matching have opposite colors at paired inputs and paired outputs. Alternating cycles admit either coloring. The odd-size path allows both unpaired endpoints to go upper. In the even case fix the upper port of the last output pair. Recursing on the permutations of sizes ⌈n/2⌉ and ⌊n/2⌋ realizes every permutation on N real ports. Honest private uniform sampling uses Fisher–Yates with unbiased rejection from the OS CSPRNG. No public proof certifies how honestly a mixer's randomness was chosen. [Waksman 1968](https://doi.org/10.1145/321439.321449) · [Beauquier and Darrot 2002](https://doi.org/10.1142/S0129626402000999) · [Theorem 1, Groenland et al., p. 2](https://arxiv.org/pdf/2208.06630#page=2)

**Conditional integrity.** From a satisfying whole-stage witness its switches permute N checked openings with multiplicity. Each private plaintext digest equals its routed public output digest. Two different strings under one digest, different ordered boards under one root or distinct successful openings under one commitment would give a SHA-384 collision. Obtaining the witness from an accepted proof requires a suitable argument-of-knowledge assumption in the adversary model. The stage circuit proves consistency with committed keys. Trustee identity and consent are separate.

**Conditional anonymity.** Openings, controls and the private map must stay secret. One honest mixer must privately sample uniformly. Although the circuit exposes one acceptance bit, the actual proof transcript requires an independent quantum simulation theorem. In the real endpoints a reduction can stop at the first earlier admitted batch losing a tracked honest record, extract that single complete witness and derive a contradictory opening or digest/root collision. It need not continue the adversary after extraction. This reasoning supplies neither a simulator nor an extractor for the concrete argument. The voter-swap theorem also needs the appropriate KEM/AEAD assumptions, authenticated admissions and trustee corruption limit.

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

The final strict wire length is `205450 + 64 × (private_input_bits + AND_gates)` bytes. On the two-ballot frozen fixture, N=2 gives 1,025 private bits: 1,024 opening bits and one switch. For the following projections let `a=(A₂−384+1)/2` be the measured mean per-row cost apart from the single switch and the first folded Boolean conjunction. Use `A₁₀₀₀₀₀ ≈ 100000a−1+384W(100000)`. Public constants affect gate simplification, so each estimate uses only this small fixture.

| Stage | Measured two-row AND count | Calculated strict proof bytes, two rows | Projected strict bytes, 100,000 rows |
|---:|---:|---:|---:|
| 0 | 18,659,066 | 1,194,451,274 | 59.75 × 10¹² |
| 1 | 15,064,983 | 964,429,962 | 48.25 × 10¹² |
| 2 | 11,541,616 | 738,934,474 | 36.97 × 10¹² |

The projections total about 145 TB for the three mixer stages alone. At 1,000 ballots the same calculation uses W(1,000)=8,977 and gives about 1.449 TB across all three stages. Both figures exclude cast arguments. The 100,000-row ciphertext circuit and its proofs were not run.


## Measured strict arguments

All six proofs were produced and then verified in separate processes on an Apple M1 Pro with 16 GiB RAM. Each public verifier used the fixed board and proof without a private witness path. Table entries group wall seconds / total CPU seconds / peak RSS MiB. These single-threaded runs shared the machine with other proving work. The populations use independent random keys and synthetic ciphertexts. Fixture choices follow the public pattern 1 + (slot mod 3). Neither run measures anonymity. [Raw commands, measurements, source fingerprints and proof hashes](evidence/kem/specialized-batch-measurements.json)

| Ballots | Stage | Actual proof bytes | Prove wall / CPU / RSS | Verify wall / CPU / RSS |
|---:|---:|---:|---:|---:|
| 1 | 0 | 597,316,362 | 20.748 / 17.890 / 7.28 | 9.792 / 8.509 / 7.14 |
| 1 | 1 | 482,305,290 | 16.626 / 14.522 / 9.45 | 8.065 / 6.929 / 9.25 |
| 1 | 2 | 369,555,786 | 13.301 / 11.219 / 7.00 | 5.153 / 5.050 / 6.83 |
| 2 | 0 | 1,194,451,274 | 46.154 / 37.859 / 7.28 | 22.785 / 19.331 / 7.33 |
| 2 | 1 | 964,429,962 | 37.202 / 32.368 / 11.00 | 18.549 / 15.153 / 11.23 |
| 2 | 2 | 738,934,474 | 32.325 / 25.137 / 8.98 | 12.377 / 11.094 / 7.92 |

The maximum observed RSS across these twelve commands was 11.23 MiB. It is a measurement on one and two ballots. Full-stage memory and time have not been measured at 100,000 ballots. A second build exercised the shared Rust batch-I/O package and verified the original two-ballot stage-2 proof with the identical circuit identifier and statement. The repository entry point also verified the one-ballot stage-2 argument from public files. The public verifier rejected a one-bit error in a temporary copy of that proof, a different authenticated stage pin and a mismatched repetition policy.

The shared reader opens regular files without following final-component symlinks, checks exact framing and public key encodings, and reconstructs the existing private witness only for the prover. Boolean acceptance and cryptographic argument verification are separate checks. [Shared Rust input reader](proof/specialized/src/batch_io.rs)

## Measured production loading and routing

On 100,000 genuine synthetic stage-zero ciphertexts, both public boards used APFS copy-on-write snapshots. Authenticated loading and freezing alone took 23.688 s wall and 903,921,664 B peak RSS. A separate run loaded and froze the same boards, allocated the private digest and control wires, ran the actual in-place Waksman circuit, and matched all 100,000 routed digests against the successor. It took 43.972 s wall, 13.651 s user CPU and 4.443 s system CPU, with 2,058,420,224 B peak RSS. The route itself took 14.803 s wall. At 1,000 rows both boards used owned byte arrays. The corresponding combined run took 0.227 s wall and 33,882,112 B peak RSS. Both sizes bind the real frozen board bytes. The route used digests computed from genuine openings during fixture preparation. These phase timings exclude the private AES-GCM and SHA-384 opening circuits and full proof generation or verification. Memory increased with the population. [Raw commands, timings, pressure guard and actual backing modes](evidence/kem/specialized-budget-diagnostic.json)
