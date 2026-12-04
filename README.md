# pqmix

pqmix contains two Rust research mixnets for synthetic ballots. The committed-key design wraps each ballot in three ML-KEM-1024 mixer envelopes and uses a two-of-three trustee opening. A new election publishes one specialized cast proof per ballot and one hidden-permutation proof for each of its three mixers. The earlier Ring-LWE program re-encrypts each ballot and uses a separate threshold-opening construction.

## ML-KEM election

New synthetic elections use the all-Rust `specialized-batch` profile. A verifier expands the six authenticated public keys once, then checks each vote against a single circuit covering all six ML-KEM-1024 encapsulations, the two-of-three shares and the encrypted ballot. Every mixer proves a complete opening and a private bijection between two pinned ciphertext boards. The cast proof checks consistency with the supplied private coins. Honest voters draw those coins uniformly. Eligibility and authorization of each credential slot are external to this proof. The implementation checks ML-KEM against a NIST test vector and native Rust outputs. It has no FIPS module validation. The first-party prover, public verifier and role controller run on a native CPU with Rust 1.96.0 and the pinned Cargo locks.

```sh
./run.sh kem specialized --help
./run.sh kem election --help
```

On the released Rust verifier and prover, the author measured **181.4 s** for a fresh one-thread cast and **79.0 s** for its separate public verification on a shared Linux Xeon. The proof was **2.93 GB**. The launcher and cast reached 38,268,928 bytes peak process RSS. The earlier M1 Pro measurement was **117.067 s** to cast and **56.738 s** to verify, with **19.89 MiB** peak cast RSS. The mix CPU budget was also exceeded on a 1,000-ballot synthetic board. At 100,000 ballots the board and permutation test reached 2.06 GB peak RSS. The complete 4 GB proof budget remains unverified. [Run a fresh private cast](proof/specialized/README.md) · [Run a complete phased election](proof/election/README.md) · [Measured costs and limits](SPECIALIZED-RESULTS.md)

On six synthetic ballots the release produced and verified nine proofs totalling 26.264 GB. The run took 42 min 36 s, including an additional public verification of the whole election. On the same machine, STEP took a median 0.130 s for six ballots with its own verification. [Six-ballot measurements](SPECIALIZED-RESULTS.md#six-ballot-linux-election)

The specialized paper gives conditional bounds for knowledge soundness and proof-transcript privacy in a split quantum random-oracle model, and a conditional two-voter anonymity theorem allowing all other voters, two mixers and one trustee to collude. The assumptions include honest independent key generation, an authenticated nonforking board and verifier installation, an open assumption about SHA-384 names for adaptively selected predicates when the first honest mixer comes later in the chain, a private single-use honest mixer and the stated encryption and hashing assumptions. The research result supplies no concrete election security level. The earlier zkVM and specialized-cast/zkVM-row profiles remain available under their own pinned policies. [Specialized paper (PDF)](pqmix-specialized.pdf) · [Formal supplement](SPECIALIZED-PROOF-ANALYSIS.md) · [Design](DESIGN.md) · [Earlier zkVM paper](pqmix-kem.pdf) · [Review record](KEM-REVIEWS.md)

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
