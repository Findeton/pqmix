# Review record

The specialized Rust paper and its formal supplement include a proof analysis by GPT-6.2 Astra at maximum reasoning effort. The paper treats a malicious-participant swap game and fixed-board tally integrity separately, gives a finite-query quantum proof model and lists the concrete primitive assumptions. [Specialized paper](pqmix-specialized.pdf) · [Code and theorem mapping](SPECIALIZED-PROOF-ANALYSIS.md)

The Fable 5.2 PASS currently on file covers the earlier Rust transport and terminal verifier for a named, authenticated quorum. The public JSON review archive contains the earlier transport and zkVM reviews. The operator separately retained the specialized referee receipts. A Fable 5.2 max reviewer gave the measurement methodology at commit 745e9847d387 a PASS for arithmetic and adequate qualification. It inspected text only and did not execute the experiments. A subsequent specialist review of commit fdefec8e8964 requested corrections to the description of the strict repetition policy and the public release provenance. The paper and protocol are reviewed separately. These later review reports are private. The 16-page manuscript archived at commit 745e9847d387 has PDF SHA-256 `a251282dbc8f8fcc3f34a908db0b3e1bd30eed3880e728a4ff76a68e5c749da1`. [Archived PDF](https://github.com/Findeton/pqmix/blob/745e9847d3871af2ee3900a6c898bf9264b191816ce6b49f7f523751ad4374a6/pqmix-specialized.pdf)

The 17-page six-ballot manuscript has PDF SHA-256 `2962488227968b7e33394bdacb6a96dca3b58920dff50439d78eef64c1995c28` and Git blob `f9b406406ccf6fd54a624c9499f82d7290a83f946434ca3e1eb2ef3419125c14`. The six-ballot experiments and the matched STEP comparison are author measurements. [Six-ballot results](SPECIALIZED-RESULTS.md#six-ballot-linux-election)

## Earlier zkVM and transport reviews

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
