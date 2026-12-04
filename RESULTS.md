# Measured runs and calculated limits

The runnable cases used eight synthetic ballots, three mixers and three trustees. The two challenge fixtures swap the first two voters’ choices. All cases recovered the complete expected payload multiset and counts **4, 2, 2**. Each test ran on the requested arm64 Mac, macOS 26.6.2, Rust 1.96.0, with one protocol worker and vendored dependencies. Times below are single observations after parameter construction in an already built release binary. They include local protocol checks and diagnostics. No network channel or remote trustee contributed to these times.

| Case | Speaker quorum | Offline dealer | Public recheck | Total |
|---|---|---:|---:|---:|
| [Toy, default fresh replicated](evidence/default.txt) | 0, 1 | 0.008 s | 0.019 s | 0.169 s |
| [Candidate, fresh replicated AB](evidence/candidate-fresh-replicated-ab-01.txt) | 0, 1 | 0.250 s | 0.103 s | 2.105 s |
| [Candidate, fresh replicated BA](evidence/candidate-fresh-replicated-ba-01.txt) | 0, 1 | 0.246 s | 0.112 s | 1.657 s |
| [Candidate, fresh replicated BA](evidence/candidate-fresh-replicated-ba-02.txt) | 0, 2 | 0.282 s | 0.107 s | 2.048 s |
| [Candidate, deterministic replicated replay](evidence/candidate-replay-replicated-ab-12.txt) | 1, 2 | 0.233 s | 0.106 s | 1.760 s |
| [Candidate, confidential evaluator](evidence/candidate-fresh-witness-ba-02.txt) | 0, 2 | <0.001 s | 0.046 s | 0.345 s |
| [Candidate, original Fiat–Shamir checks](evidence/candidate-fresh-fs-ab-01.txt) | 0, 1 | 0.001 s | 4.747 s | 21.774 s |

The replica checks passed for all three possible corrupt-trustee identities. For each accepted ballot or shuffle, its two visible residual shares determined the complete accepted public residual transcript. For every accepted statement, a second simulation independently sampled a public masked input and one trustee’s raw private tapes, then checked the completed residuals without an applicant witness. For the tally opening, the simulator with just one actual trustee’s allowed inputs and the public masked values reproduced every piece of the public opening exactly. Three independently sampled opening simulations recovered the same labels. These are implementation checks of the simulation algorithms. Equal vote counts between experiments are a correctness check. The anonymity conclusion comes from the reduction. [End-to-end proof](REPLICATED.md) · [Independent checks](examples/verify_model.rs)

Each candidate replicated election used **1,840,240** one-time witness-mask bits and **240** one-time scalar opening masks. It verified 33 cast/mix endorsements and 12 opening endorsements. Packed masked-input bits and the six public residual vectors occupied **47,526,544 bytes** when counting eight bytes per CRT residue. This count excludes keys, signatures, ciphertexts, framing and transport. The entire ballot board has a typed in-process API. A complete wire encoding and measurements of network bandwidth are open.

The two candidate replay logs agree on every non-timing line, including the 384-bit fingerprint `9c26717f47e786454a8e0f791fd0bbdf87ed3dc110b8b14e1f238b7ab0794184d7c08d344a11023dc7717ffefd15b1e5`. Public replay coins include one-time signing secrets. All privacy claims use the fresh-coin model. [First replay](evidence/candidate-replay-replicated-ab-12.txt) · [Second replay](evidence/candidate-replay-repeat.txt)

## Arithmetic and unmeasured capacity

For an accepted candidate submission, the ranges of the reconstructed bits bound the true undoubled residual by **1,572,880**, including all three layers. Normalizing the doubled phase and allowing for the integer plaintext grid gives an error at most **7.082 × 10⁻³⁸**, below the **1/4** required by the two-rule decoder. The original larger grid budget also gives **0.0229883941633**. The Python checker reproduced both values and exhaustively checked 931 valid small-modulus roundings and all 13,824 triples of four-row pre-, honest-, and post-mix permutations, including every output prefix. The Rust suite passed **17 tests**, including mask binding, certification before release, co-holder disagreement, one-use keys, and exact one-corrupt projections. [Independent output](evidence/model-check.txt) · [Rust test output](evidence/cargo-test.txt)

With N ballots, degree n, payload width ℓ and three mixers, the replicated checks use N(10n + 9ℓ) + 3N(N + 6n + 4ℓ) witness-mask bits. The final opening uses Nℓ additional scalar masks. At N = 65,536, n = 8,192 and ℓ = 30, this gives **27,958,575,104** witness-mask bits plus **1,966,080** opening masks. One stage alone has over 4.29 billion permutation bits. Materializing six copies of the three-limb input tape for that stage as this implementation does would take roughly **1,009 GiB**, before other arrays and allocator overhead. The full-capacity board was not run.

## Security interpretation and source record

The default protocol replaces the earlier Fiat–Shamir validation with private linear witness checks. Its proof uses one hidden dealer contribution and four two-base encryption replacements for the two challenge voters and their rerandomizations at the first honest mixer. Publishable evidence includes the conditioned theorems and the measurements. An attack cost, a concrete post-quantum security level, protection against adaptive compromise, and a deployed system audit were not established. The closest compact-encryption reduction is Lyubashevsky, Peikert and Regev’s Lemma 8.3. Its published distributions differ from the exact assumptions here. Zyskind et al.’s Theorem 1 proves security for a different threshold-rounding protocol in an ideal arithmetic model. Lamport one-time signatures authenticate the trustee batches under the computational assumptions recorded in the proof. [Compact-encryption Lemma 8.3](https://web.eecs.umich.edu/~cpeikert/pubs/toolkit.pdf#page=39) · [Threshold-rounding Theorem 1](https://web.eecs.umich.edu/~cpeikert/pubs/threshold-fhe.pdf#page=5) · [Lamport’s construction](https://www.microsoft.com/en-us/research/publication/constructing-digital-signatures-one-way-function/)

The original design and Rust source archive retained their SHA-256 digests throughout the work.

| Original input | SHA-256 |
|---|---|
| DESIGN.md | `5a009c699036f1b5b38379f49413b24c4a2484c55046798d6df82a3fce6b69ab` |
| pqmix-0.1.0.tar.gz | `fb1a93852995079889cbed7e254142a185759e0970bc58c53e6425c13fc5371f` |
