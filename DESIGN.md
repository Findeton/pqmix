# Committed-key ML-KEM protocol

The normative protocol and security games are in the paper. The conformance table identifies the Rust implementation and remaining assumption for each rule. The original Ring-LWE profile has its own replicated-check and doubled-opening specifications. [Paper](pqmix-kem.pdf) · [Rust conformance](PROTOCOL-CONFORMANCE.md) · [Earlier Ring-LWE profile](REPLICATED.md)

## 1. Setup and trust

An independently authenticated authority freezes a fixed list of eligible credential slots, six independently generated recipient public keys, three stage-tag commitments and a session. At least one of three mixers must keep its entire operation confidential and use its key once. The two designated voters remain honest. The game permits all other voters, two mixers and one trustee to collude after honest role-key generation. A stopped run and its public prefix count in the privacy experiment.

## 2. Parameters

The release implements ML-KEM-1024 with module rank 4, polynomial degree 256 and modulus 3329. Its centered-binomial parameters are both 2 and its ciphertext compression widths are 11 and 5. Each ballot is one canonical 30-byte choice. Every byte is shared by an independent random affine polynomial over F257 at trustee coordinates 1, 2 and 3. Each share gets its own envelope and the triple is wrapped in three mixer envelopes. The SHA-384 commitment binds the context, the AES-256-GCM key and a secret HKDF-derived blinder. [Rust relation and envelope](proof/relation/src/envelope.rs)

## 3. Cast evidence

Each cast receipt binds a fixed session, roster, credential, position and digest to a complete valid six-encapsulation witness. The public board verifies all N slots, exact widths and distinct outer KEM headers before admitting a cast list. Credential ownership and who submitted a cast come from external authentication. [Cast and row relations](proof/relation/src/lib.rs) · [Rust board observer](proof/board/README.md)

## 4. Mixing

The honest role first reserves the authorized predecessor for one pass. It verifies the authenticated prefix, checks each complete row on access, draws a uniform private permutation, peels and proves each row, and stages outputs privately. A row proof binds both positional trees to a deterministic pseudorandom tag of the predecessor index. N distinct tags under one committed stage key certify a bijection given extractable proofs and binding commitments. Each complete successor goes through admission. Failure leaves a terminal record. [Rust election controller](proof/election/README.md)

## 5. Opening

A trustee opens only after the complete chain and independently authorized quorum-specific terminal digest are checked. The archive contains two per-envelope key openings for each row. Two shares recover the choice by interpolation. The sender also knows the ephemeral keys, so matching an opening establishes ciphertext consistency. Authentication of release consent comes from the board authority. The threshold is on the vote shares. [Rust terminal verification](kem/src/terminal.rs)

## 6. Conditional security

Proposition 1 bounds acceptance of an incorrect tally on a fixed authenticated board. Theorem 2 bounds a quantum observer’s ability to distinguish a swap of two honest choices. Its reduction cuts the transcript at the first honest mixer. It charges commitment hiding, PRF security, single-challenge ML-KEM CCA security, KDF and AEAD security, honest decryption failure, and compatible full-transcript simulation and extraction including quantum disturbance. FIPS 203’s honest-use estimate gives a modeled six-encapsulation failure contribution of about 2^−155.6 at 100,000 ballots. Header and tag collisions, dishonest participants’ aborts and proof-system completeness are separate. There is currently no numerical election security level or concrete malicious-participant anonymity theorem for the RISC Zero receipts. [Games and quantitative hypotheses](pqmix-kem.tex) · [Pinned receipt fields](proof/evidence/receipt-fields.md)

## 7. Storage and measured cost

The four successive board widths are 10,044, 8,400, 6,756 and 5,112 bytes per ballot. At 100,000 ballots the Rust transport used 12.98 MiB peak RSS, the four-board structural observer used 24.58 MiB and the largest pair of temporary ciphertext boards occupied 1.8444 GB on disk. The structural scan verified zero receipts. A complete certified election at this size requires 400,000. The measured native cast prover exceeded the one-second budget. Whole-election proof time and memory remain unmeasured. [Commands, raw results and budget comparison](KEM-RESULTS.md)
