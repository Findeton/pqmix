# Review record

GPT-6.2 Astra at maximum reasoning effort developed the conditional two-voter swap reduction and checked the Rust implementation against each paper assumption. The conformance table names the enforcing Rust function, test or external premise. Its three material external requirements are an authenticated fixed board, a private one-use honest mixer with protected state, and quantum security of the complete public proof transcript. [Manuscript](pqmix-kem.pdf) · [Protocol conformance](PROTOCOL-CONFORMANCE.md)

## Independent Fable review

The model requested for the independent referee rounds was Anthropic’s Claude Fable 5.2 at maximum effort. The completed reports record the provider identifier `claude-fable-5-2`. The referees examined submitted text without execution or network tools. All reported tests and timings were run by the experimenters on the local Mac. The input hashes identify exactly what each referee received. [Per-round record](evidence/kem/model-reviews.json)

| Component at the 4 December 2026, 11:27 UTC cutoff | Reported outcome and scope |
| --- | --- |
| Earlier mathematical manuscript | Two substantive revision rounds. The second returned a partial response without a recorded opening verdict. It confirmed the permutation and primitive-hybrid accounting and required an explicit quantum extractor-disturbance bound and a candid receipt-status statement. |
| Earlier transport and terminal verifier | First round required changes. Second round passed the limited claim of unique tally recovery under a previously authenticated terminal root for the pair named in that root. The implementation in those reviews was superseded. |
| Earlier proof/board code | Two rounds required documentation, trust-boundary and reproducibility changes. They cited credential-handle authentication, protected paths to verifier binaries, and the difference between guest execution and a verified receipt. |
| Execution measurements | The referee identified exact dependence of an internal user-cycle counter on a private index. Subsequent Rust replays reproduced the full CSV. Source inspection separated the honest public shutdown threshold from the host’s private counter. |
| Current Rust transport and terminal verifier | **PASS.** The referee accepted the bounded fixed-root, named-pair uniqueness claim and the separation between the fast transport and the proof-gated election. The Rust regression suite now includes all eleven tests, with checks that isolate full-row changes, verify zero callbacks on a changed terminal board, and trace the use of the sampled permutation. The reviewed transport and terminal cryptographic paths are unchanged. [Complete report](evidence/kem/reviews/rust-transport-1.md) |
| Current Rust controller, proof stack and matching manuscript | Fresh independent review was requested. At this cutoff the complete Rust protocol and final manuscript still awaited a Fable verdict. |

The revised proof incorporates complete admission gates for each stage, a durable one-pass honest receiver, all abort prefixes, the distinction between threshold recovery and voter anonymity, and a bound for the quantum disturbance of activating extraction. The paper also states what genuine proofs had actually been produced by its timestamp. The fixed-board uniqueness result and the two-voter theorem have different extraction requirements. [Mathematical source](pqmix-kem.tex)

A model verdict applies to the reviewed scope and the listed file identities. A full, independent cryptographic audit, a machine-checked reduction and a post-quantum proof of the concrete RISC Zero receipt simulator and extractor remain open.
