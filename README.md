# pqmix
A Rust mixnet for post-quantum voting research, with lattice-based ballot encryption, verifiable shuffles, and threshold decryption.

The default `replicated` protocol checks private ballot and shuffle witnesses with three trustees, then opens the doubled tally phase using one-time masks. Its two-voter anonymity proof permits all remaining voters, two mixers and one trustee to collude. It assumes honest distributed key setup, an honest confidential offline dealer, an authenticated nonforking board, private delivery of preprocessing, fresh private coins and the stated quantum Ring-LWE and authentication assumptions. Any participant can halt. [End-to-end proof](REPLICATED.md) · [Opening proof](OPENING.md) · [Measurements](RESULTS.md)

## Run

From the repository root, use a system linker, rustup and Rust **1.96.0**. Cargo uses the lockfile and vendored sources in frozen, offline mode. The optional independent calculator uses only the Python standard library.

```sh
./run.sh
./run.sh candidate fresh replicated ab 01
./run.sh candidate fresh replicated ba 01
./run.sh candidate replay replicated ab 12
cargo +1.96.0 test --frozen --all-targets --features research-replay
python3 checks/verify_model.py
```

The default runs the toy parameters with fresh coins. The candidate has ring degree 8,192 and 30 payload coefficients. Both process eight synthetic votes and three mixers. `ab` and `ba` select the private assignment of the first two fixture votes. Choices `01`, `02` and `12` select the two trustees that act as speakers. Every piece also needs its second holder’s endorsement, so all three trustees participate. The expected output contains `public_verification=pass`, `counts=[4, 2, 2]`, and `coupled_corrupt_views=3`. The experiment checks the full padded payload multiset. Replay makes every participant’s secrets public and serves only to reproduce the run. The CLI, timing and internal diagnostics belong to the experiment operator. [Runner](src/bin/v2.rs) · [Dependency lock](Cargo.lock)

## What differs between profiles

| Argument | How an accepted cast or mix is checked | Anonymity result |
|---|---|---|
| `replicated` | The applicant broadcasts its masked witness bits. Each trustee uses its two shares of every bit to compute residuals of the public equations. Co-holders must agree, every sum must equal zero, and every trustee endorses the result. | Conditional end-to-end swap theorem with one static corrupt trustee and an honest offline dealer. [Proof](REPLICATED.md) |
| `witness` | A confidential online evaluator receives the entire witness, replays the seeded relation, and signs a statement-specific receipt. | Separate theorem that additionally trusts the online evaluator with votes and permutations. [Proof](ANONYMITY.md) |
| `fs` | The original ballot and two-stage shuffle proofs are checked in credential- and stage-specific v2 contexts. | Full malicious-participant anonymity and quantitative QROM soundness remain open. [Exact proof obligations](SHUFFLE-STATUS.md) |

All profiles use the same opening. Before the first ballot is encrypted the runner prepares the input masks needed by the selected profile and the final-opening masks. The online computations bind single-use packages to their statements. For each opening piece, both holders sign a matching first-round batch before an honest party can emit the selected rounding share. A signature in the second round binds the complete first-round transcript. Role verification keys are pinned before casting. The external verification function takes the public transcript, public keys and the previously retained board digest. [Private inputs](src/v2_private_check.rs) · [Linear checks](src/v2_linear.rs) · [Role endorsements](src/v2_auth.rs) · [Public verifier](src/v2_board.rs)

All roles execute in one local process. The authenticated board, private channels and their role isolation are modeled. The code implements the algebra, one-time signatures and public verification of typed records. A network protocol, persistent cross-process one-use ledger, whole-board wire decoder and protection against host compromise are outside this experiment. Signer and dealer secrets must remain confidential in the threat model. The security proof allows an adversary to learn prospective ordered labels at the second-round release and then withhold final delivery.

This directory is a separate derivative of pqmix 0.1.0. It retains the original ring arithmetic, encryption scheme, parameter constructor and re-encryption algorithm. The protocol choices and original-input hashes are recorded in the [measurement report](RESULTS.md).

The pqmix crate is available under the [MIT license](LICENSE). The vendored dependencies retain their upstream license notices.
