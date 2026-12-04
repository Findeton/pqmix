# Committed-key ML-KEM protocol

New registrations use one specialized Rust cast proof and one proof for each whole mixer stage. The authority selects the profile and both circuit identifiers before casting. The ballot and threshold-opening encodings also support the previously published zkVM profile. [Specialized paper](pqmix-specialized.pdf) · [Specialized proof analysis](SPECIALIZED-PROOF-ANALYSIS.md) · [Earlier zkVM paper](pqmix-kem.pdf) · [Original Ring-LWE construction](REPLICATED.md)

## 1. Setup and trust

An independently authenticated authority freezes a fixed list of eligible credential slots, six independently generated recipient public keys, three stage-tag commitments and a session. At least one of three mixers must keep its entire operation confidential and use its key once. The two designated voters remain honest. The game permits all other voters, two mixers and one trustee to collude after honest role-key generation. A stopped run and its public prefix count in the privacy experiment.

## 2. Parameters

The release implements ML-KEM-1024 with module rank 4, polynomial degree 256 and modulus 3329. Its centered-binomial parameters are both 2 and its ciphertext compression widths are 11 and 5. Each ballot is one canonical 30-byte choice. Every byte is shared by an independent random affine polynomial over F257 at trustee coordinates 1, 2 and 3. Each share gets its own envelope and the triple is wrapped in three mixer envelopes. The SHA-384 commitment binds the context, the AES-256-GCM key and a secret HKDF-derived blinder. [Rust relation and envelope](proof/relation/src/envelope.rs)

## 3. Cast evidence

Each cast receipt binds a fixed session, roster, credential, position and digest to a complete valid six-encapsulation witness. The public board verifies all N slots, exact widths and distinct outer KEM headers before admitting a cast list. The specialized verifier derives all 96 public matrix polynomials and six public-key hashes once per authenticated key roster. The first message of the proof binds the pre-existing credential registry. The Boolean circuit evaluates all six private encapsulations, F257 share arithmetic, HKDF, commitments, AES-GCM tags and the nested row digest. Credential ownership and who submitted a cast come from external authentication. [Cast and row relations](proof/relation/src/lib.rs) · [Rust board observer](proof/board/README.md)

## 4. Mixing

The honest role first reserves the authorized predecessor for one pass. It verifies the authenticated prefix, checks each complete row on access, draws a uniform private permutation, peels the records and stages outputs privately. The default batch circuit checks every opening commitment and GCM tag in canonical predecessor order. Private Waksman switches route the SHA-384 digests of the authenticated plaintexts to exactly the public successor positions. A trusted verifier recomputes both ordered roots. The older row-proof profile binds each row by a positional proof and a predecessor tag. Each complete successor goes through admission. Failure leaves a terminal record. [Rust election controller](proof/election/README.md)

## 5. Opening

A trustee opens only after the complete chain and independently authorized quorum-specific terminal digest are checked. The archive contains two per-envelope key openings for each row. Two shares recover the choice by interpolation. The sender also knows the ephemeral keys, so matching an opening establishes ciphertext consistency. Authentication of release consent comes from the board authority. The threshold is on the vote shares. [Rust terminal verification](kem/src/terminal.rs)

## 6. Conditional security

The specialized proof uses 512 parallel three-party commit-and-open repetitions. Don, Fehr, Majenz and Schaffner’s Theorem 4.2 bounds failure of terminal extraction under the stated quantum random-oracle model. A separate proof simulates the two opened party views and charges adaptive reprogramming using Grilo, Hövelmanns, Hülsing and Majenz’s Theorem 1. The full-stage witness gives a private bijection. In the two-voter swap game, the reduction can stop at the first lost designated record and extract just that failing batch. It includes every public abort prefix. Completed-board integrity separately accounts for all accepted statements. The corruption model allows all other voters, two mixers and one trustee to collude after honest independent key generation. Authentication, one honest private one-use mixer, endpoint security and the stated post-quantum primitive assumptions remain necessary. The ideal-oracle proof gives no numerical election rating for the installed SHAKE256 and ML-KEM implementations. [Specialized analysis and theorem statements](SPECIALIZED-PROOF-ANALYSIS.md) · [Specialized paper](pqmix-specialized.pdf)

For the earlier direct RISC Zero profile, adaptive simulation of all receipt fields and compatible extraction remain unproved. Its 96-bit vendor target and the interactive proof properties give no concrete malicious-participant anonymity estimate. [Historical game](pqmix-kem.tex) · [Receipt fields](proof/evidence/receipt-fields.md)

The standalone final verifier requires the externally authenticated root for the authorized trustee pair and ciphertext list. An authority record explicitly identifies its proof profile. The specialized adapters reject either FIPS SHAKE256 input length on the verifier's locally reconstructed view before finalization. Circuit identifiers bind the proof sources listed in the build script. The controller, public I/O, release policy and installed executables also require authentication.

## 7. Storage and measured cost

The four ciphertext board widths are 10,044, 8,400, 6,756 and 5,112 bytes per ballot for every committed-key profile. A new complete election accepts N cast proofs and three batch proofs. On the M1 Pro, a fresh complete cast took 117.067 seconds on one thread and an independent verifier took 56.738 seconds. Peak RSS was 19.89 and 18.06 MiB respectively, while the public proof occupied 2,928,430,154 bytes. At 1,000 ballots, the specialist first-batch prover crossed the 7.490-second CPU allowance before completing its first commitment pass. The optimized immutable snapshot reader and the complete digest-routing phase reached 2,058,420,224 bytes peak RSS at 100,000 rows. The working set grew from 33,882,112 bytes at 1,000 rows. A complete 100,000-row proof would involve the per-row Boolean computations in addition to those phases. Its peak memory remains unmeasured. [Specialized results and budget checks](SPECIALIZED-RESULTS.md) · [Earlier measurements](KEM-RESULTS.md)

On a shared Linux Xeon with one full logical CPU, a fresh cast and public verification took 172.197 and 79.311 wall seconds. The 100,000-ballot routing and header test peaked at 2,132,373,504 bytes. The full large proof and verifier remain unmeasured. [Manuscript measurements](pqmix-specialized.pdf)
