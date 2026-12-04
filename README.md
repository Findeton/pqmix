# pqmix

pqmix contains two Rust research mixnets for synthetic ballots. The committed-key design wraps each ballot in three ML-KEM-1024 mixer envelopes and uses a two-of-three trustee opening. Its public evidence comprises one cast proof and three mixer-row proofs per ballot. The earlier Ring-LWE program re-encrypts each ballot and uses a separate threshold-opening construction.

## ML-KEM election

Use Rust 1.96.0 with Cargo and a system linker. The first build uses the published Cargo locks. The local proving path additionally needs the pinned RISC Zero guest compiler and a trusted native `r0vm`. The transport, private roles, election controller, board observer, proof guest, proof host and diagnostic programs are Rust.

```sh
./run.sh kem binaries
./run.sh kem election --help
./run.sh kem board --help
```

The election controller checks the frozen roster and authenticated predecessor before an honest mixer opens any input. Trustees require a verified chain and the authorized quorum-specific terminal digest. The public verifier reconstructs every expected statement and checks the receipts. A synthetic operator can supply local pins for an experiment. Authority over real voter registrations, submission rights and board freezes is an external assumption. [Build the pinned proof implementation](proof/README.md) · [Run the phased election](proof/election/README.md) · [Verify the public board](proof/board/README.md)

The paper gives a conditional two-voter swap theorem. The adversary may control every other voter, two of three mixers and one trustee after independent honest key generation. Applying that theorem to the particular RISC Zero receipts still requires a quantum proof of simulation and extraction that covers receipt metadata. The local prover’s exact execution counters can depend on a private predecessor index. The private proving host, disk access and one-use state belong inside the honest mixer’s trust boundary. [Design](DESIGN.md) · [Paper (PDF)](pqmix-kem.pdf) · [Paper source](pqmix-kem.tex) · [Protocol conformance](PROTOCOL-CONFORMANCE.md) · [Measurement record](KEM-RESULTS.md) · [Model reviews](KEM-REVIEWS.md)

### Quick transport and terminal check

```sh
./run.sh kem
./run.sh kem verify -in testdata/terminal-mlkem1024-n1.pqmx \
    -root "$(cat testdata/terminal-mlkem1024-n1.root)"
```

The first command runs eight synthetic ballots and recovers counts `[3,3,2]`. The second verifies a fixed public archive and recovers `[1,0,0]`. These commands check terminal openings for the named pair and report which proof stages ran. Certification of all casts, the three permutations and consistency of all trustee shares requires the receipt-gated election. [Public vector](testdata/README.md) · [Rust terminal verifier](kem/src/terminal.rs)

## Ring-LWE re-encryption mixnet

The default `replicated` protocol checks private ballot and shuffle witnesses with three trustees, then opens the doubled tally phase using one-time masks. Its two-voter anonymity proof permits all remaining voters, two mixers and one trustee to collude. It assumes honest distributed key setup, an honest confidential offline dealer, an authenticated nonforking board, private delivery of preprocessing, fresh private coins and the stated quantum Ring-LWE and authentication assumptions. Any participant can halt. [End-to-end proof](REPLICATED.md) · [Opening proof](OPENING.md) · [Measurements](RESULTS.md)

### Run the Ring-LWE program

From the repository root, use a system linker, rustup and Rust **1.96.0**. Cargo uses the lockfile and vendored sources in frozen, offline mode. The independent arithmetic and permutation checks are a Rust example.

```sh
./run.sh
./run.sh candidate fresh replicated ab 01
./run.sh candidate fresh replicated ba 01
./run.sh candidate replay replicated ab 12
cargo +1.96.0 test --frozen --all-targets --features research-replay
cargo +1.96.0 run --quiet --frozen --release --example verify_model
```

The default runs the toy parameters with fresh coins. The candidate has ring degree 8,192 and 30 payload coefficients. Both process eight synthetic votes and three mixers. `ab` and `ba` select the private assignment of the first two fixture votes. Choices `01`, `02` and `12` select the two trustees that act as speakers. Every piece also needs its second holder’s endorsement, so all three trustees participate. The expected output contains `public_verification=pass`, `counts=[4, 2, 2]`, and `coupled_corrupt_views=3`. The experiment checks the full padded payload multiset. Replay makes every participant’s secrets public and serves only to reproduce the run. The CLI, timing and internal diagnostics belong to the experiment operator. [Runner](src/bin/v2.rs) · [Dependency lock](Cargo.lock)

### What differs between profiles

| Argument | How an accepted cast or mix is checked | Anonymity result |
|---|---|---|
| `replicated` | The applicant broadcasts its masked witness bits. Each trustee uses its two shares of every bit to compute residuals of the public equations. Co-holders must agree, every sum must equal zero, and every trustee endorses the result. | Conditional end-to-end swap theorem with one static corrupt trustee and an honest offline dealer. [Proof](REPLICATED.md) |
| `witness` | A confidential online evaluator receives the entire witness, replays the seeded relation, and signs a statement-specific receipt. | Separate theorem that additionally trusts the online evaluator with votes and permutations. [Proof](ANONYMITY.md) |
| `fs` | The original ballot and two-stage shuffle proofs are checked in credential- and stage-specific v2 contexts. | Full malicious-participant anonymity and quantitative QROM soundness remain open. [Exact proof obligations](SHUFFLE-STATUS.md) |

All profiles use the same opening. Before the first ballot is encrypted the runner prepares the input masks needed by the selected profile and the final-opening masks. The online computations bind single-use packages to their statements. For each opening piece, both holders sign a matching first-round batch before an honest party can emit the selected rounding share. A signature in the second round binds the complete first-round transcript. Role verification keys are pinned before casting. The external verification function takes the public transcript, public keys and the previously retained board digest. [Private inputs](src/v2_private_check.rs) · [Linear checks](src/v2_linear.rs) · [Role endorsements](src/v2_auth.rs) · [Public verifier](src/v2_board.rs)

All roles execute in one local process. The authenticated board, private channels and their role isolation are modeled. The code implements the algebra, one-time signatures and public verification of typed records. A network protocol, persistent cross-process one-use ledger, whole-board wire decoder and protection against host compromise are outside this experiment. Signer and dealer secrets must remain confidential in the threat model. The security proof allows an adversary to learn prospective ordered labels at the second-round release and then withhold final delivery.

This directory is a separate derivative of pqmix 0.1.0. It retains the original ring arithmetic, encryption scheme, parameter constructor and re-encryption algorithm. The protocol choices and original-input hashes are recorded in the [measurement report](RESULTS.md).

The pqmix source is available under the [MIT license](LICENSE). Dependencies and the public NIST test vector retain their upstream notices.
