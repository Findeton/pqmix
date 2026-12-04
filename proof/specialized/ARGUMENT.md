# The specialized Boolean-circuit argument

The prover knows a private bit vector $w$. The verifier independently constructs a public circuit $C_s$ and accepts a proof of $C_s(w)=1$. The public application supplies a 48-byte digest of its canonical statement, including the relation version and all relevant election inputs. The argument engine accepts no circuit description from the proof. Its verifier needs the public input, configured repetition count and proof. The engine is implemented in Rust and takes its randomness from the operating system. [Implementation](src/argument.rs) · [Circuit interface](src/circuit.rs)

## Private evaluation

For each repetition, sample independent 64-byte tape seeds and independent 64-byte commitment blinders for each of three parties. Sample a fresh public 48-byte salt for the whole proof. Fixed domain prefixes separate commitment, challenge, input tape and AND tape. The tape context includes the proof version, repetition count, public statement digest, salt, repetition index, party index and seed.

For each private bit, parties 0 and 1 take shares from their input tapes. Party 2 gets the XOR of those shares and the witness bit. Public bit $b$ uses the sharing $(b,b,b)$. XOR is componentwise and NOT complements all three shares. At an AND gate, party $i$ receives a fresh mask bit $r_i$ from its AND tape and sets, with cyclic subscripts,

```text
z_i = (x_i & y_i) XOR (x_i & y_{i+1}) XOR (x_{i+1} & y_i) XOR r_i XOR r_{i+1}.
```

XORing all three results cancels the mask bits and gives the AND of the reconstructed inputs. The circuit has one public accepting output. The three output shares are included in the first message and their XOR must be one.

The closest published results are Giacomelli, Madsen and Orlandi's Proposition 4.1 for their arithmetic decomposition and Proposition 4.2 for its three-special-sound Sigma protocol. Here the ring is the two-element field. Encoding a constant with three copies gives a valid public sharing because their XOR is the constant. It differs from adding a constant to one party by a known public sharing of zero. The AND and XOR recurrences above show correctness for this convention. Retaining only input and AND shares omits values that the public circuit computes deterministically. [ZKBoo, §§4.1–4.2 and Appendix A](https://files.usenix.org/s3fs-public/cdn/sec16_paper_giacomelli.pdf)

## First message and opened views

Each of the $3r$ commitments is a single SHAKE256 invocation truncated to 48 bytes. Its canonical preimage, in order, is the eight-byte profile magic, view domain, repetition count, statement digest, public salt, repetition index, party index, that party's seed and blinder, then one chronological packed bit for each private input share or AND output share. The suffix is the total number of these events and that party's output bit. Bits are least-significant first and final-byte padding is zero. Repetition counts and indices are little-endian u16. Event counts are little-endian u64. Distinct domain strings in the source include their terminating zero byte.

The separate challenge hash absorbs the magic, challenge domain, repetition count, statement digest, salt, four gate counts and all commitments and output-share bytes in round order. SHAKE256 produces exactly $8r$ bytes. Each little-endian u64 modulo three selects $e$. The verifier opens $A=e$ and $B=(e+1)\bmod 3$. It reconstructs $A$'s AND output for every gate using both parties' input wires and mask tapes. The argument supplies $B$'s AND output. At a private input the argument supplies party 2's share if party 2 is opened. Otherwise that field is a required zero. The verifier reconstructs input shares for parties 0 and 1 from their own seeds.

A public decoder can therefore reconstruct the complete pair of ordinary commitment openings, including the omitted deterministic bits, from the compact response. The implemented verifier streams these decoded bytes into the two hash states and checks both digests, both output shares and exact EOF. Unused lane bits and hidden input padding must be zero. Public count fields are checked against the verifier's actual circuit evaluation and never allocate a prover-selected gate list. The caller sets the required repetition count independently of the proof header.

## Knowledge and privacy

**Interactive knowledge.** For one repetition, three accepting challenges against the same fixed triple of views verify each cyclic party computation. XOR the three committed input shares at each input gate. Gate induction gives a witness for the accepting output. For parallel repetition the extractor can scan the repetitions and all three local challenge checks in polynomial time. With no valid witness and binding commitments, each repetition allows at most two of the three challenges. Under perfect uniform trits this gives $(2/3)^r$. Under the implemented 64-bit map, the strongest two residues have total mass $2/3+1/(3\cdot2^{64})$, independently per coordinate. This is a fixed-first-message argument. [ZKBoo, Proposition 4.2](https://files.usenix.org/s3fs-public/cdn/sec16_paper_giacomelli.pdf)

**Noninteractive extraction in the ideal-hash model.** View commitments are separate hash elements. For an ordinary commit-and-open verifier the compact proof decoder reconstructs exactly the opened preimages and the public acceptance predicate above. With $\ell=3r$, $\kappa=2r$, commitment width $n=384$, the three-view extraction property and the implemented challenge distribution, Don, Fehr, Majenz and Schaffner's Theorem 4.2 gives the following final-output extraction error in its quantum-accessible random-oracle model,

```text
(66r + 60) Q^3 / 2^384 + 20 Q^2 (2/3 + 1/(3·2^64))^r.
```

At r = 512 the cubic coefficient is 33,852. Its contribution already exceeds one at Q = 2¹²³. The meaningful probability bound is clipped at one. Concrete running time and the security of the deployed primitives require separate analysis.

Their Remark 3.6 allows a larger challenge-hash output with commitments truncated to the desired width. Their `simulation error = 0` concerns imitating the oracle in their knowledge extractor. A witness-hiding transcript simulator is a separate property. Applying this bound to an application charges any queries needed by the adversary-to-ordinary-proof decoder and auxiliary proved reductions, and charges statement-digest collisions when interpreting the digest as a binding to the full public statement. SHAKE256 implements the idealized oracle and tapes concretely. SHAKE256 has a 512-bit sponge capacity. Widening its private inputs changes the ideal-oracle seed-guessing term. Any concrete security estimate must also account for the sponge construction and the costs of the reduction. [DFMS, Definition 3.1, Remarks 3.6–3.8 and Theorem 4.2](https://ir.cwi.nl/pub/32496/32496.pdf)

**Honest opened-pair privacy.** Fix a challenge. In the ideal random-tape experiment, the two opened input shares can be sampled without the private witness. If party 2 is opened, the absent party 0 or 1 supplies an unseen fresh input pad. For each AND, the second opened party's share has an unseen fresh mask from the hidden party. The simulator samples that share and computes the first share with its known wires and masks. The hidden output share follows from the public accepting output and the two computed output shares. Replacing tapes generated from hidden seeds entails a pseudorandomness assumption. Hiding the unopened hashed view uses its separate independent secret blinder. The companion paper bounds commitment hiding, hidden tapes and adaptive challenge programming over all simulated statements in its query-bounded model. Machine runtime, published private diagnostics and prover compromise require their own observation model. [Full simulator and two-voter theorem](../../SPECIALIZED-PROOF-ANALYSIS.md) [ZKBoo, Proposition 4.1 and Appendix A](https://files.usenix.org/s3fs-public/cdn/sec16_paper_giacomelli.pdf)

## Format and cost

The header contains the eight-byte magic, trusted u16 repetition count, 48-byte statement digest, 48-byte public salt and four u64 gate counts, ordered inputs, ANDs, XORs and NOTs. It occupies 138 bytes. Each repetition contributes three 48-byte commitments, one output byte, and two openings of a 64-byte seed and a 64-byte blinder. Responses are streamed in batches of up to 64 repetitions. In each batch the opened seeds and blinders precede one packed word per input or AND event. All output shares and commitments precede all responses.

For $I$ private inputs, $A$ AND gates and $r$ repetitions, the exact byte length is

```text
138 + 401r + ceil(r / 8) (I + A).
```

At $r=512$ this is **205,450 + 64(I + A)** bytes. The prover evaluates the circuit twice per batch, using the same private inputs and coins on the second pass. It keeps $O(r)$ first-message records, seeds and blinders, one batch of tape and view hash states, a 128 KiB I/O buffer and the circuit's live wires. The verifier replays once per batch. Neither role stores a copy of the entire gate list or all gate views. A retained proof consumes its full encoded length on disk. Runs that retain only the byte stream's digest cannot later replay that specific proof without the bytes. The live circuit itself can grow with batch or board size. Peak process memory and run time require measurements of the selected relation.

At 512 repetitions the prover retains 196,608 bytes of seed and blinder elements, 74,240 bytes of first-message elements and 512 challenge bytes, or 271,360 bytes in total for those arrays. On the measured Apple Silicon target both pinned Rust SHAKE state types occupy 352 bytes according to `std::mem::size_of`. A full 64-lane commitment pass has 320 tape readers and 192 view hash states (180,224 bytes). Its response pass has 320 tape readers (112,640 bytes). A full verifier batch has 256 tape readers and 128 view hash states (135,168 bytes). These component counts exclude temporary blocks, I/O buffering, stack, allocator overhead and the circuit. Use process measurements for peak RAM.

The Boolean engine also supports lower repetitions for diagnostics, and the verifier accepts only its caller's configured value. Repetition figures describe the specified argument or its ideal-model bound. They do not establish overall voting security or imply that a full proof meets an operational budget.

Binius64 offers a separate Rust proof system over 64-bit word constraints and specialized word-level gadgets. A performance comparison would require expressing the relation in its word interface, measuring the selected zero-knowledge prover and checking the assumptions for that instance. No Binius64 result is attributed to this Boolean protocol. [Binius64 code and circuit model](https://github.com/binius-zk/binius64) · [Binius project documentation](https://www.binius.xyz/basics)
