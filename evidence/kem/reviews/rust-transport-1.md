**Verdict: PASS** for the bounded scope: a synthetic, single-operator ML-KEM-1024 transport and a secret-free check of a terminal archive against a root fixed before the openings exist. I found no code defect that breaks a bounded claim. The pass does not cover election integrity, privacy, the proof-gated programs or any performance figure.

## Review scope

- **Reviewed:** only the listed files: the `kem/` crate (manifest, lock, sources, bench, tests), `proof/relation/` (manifest, `lib.rs`, `envelope.rs`), `run.sh`, `src/bin/pqmix-kem-cli.rs`, `testdata/`, and the recorded test log.
- **Method:** reading only, no tools. I compiled and ran nothing. The test log is the submitter's evidence and carries no toolchain, commit or command line.
- **Not verified:** any file SHA-256, the archive hash, the root, or the lock checksums. I hand-decoded only the first 15 bytes of the vector (magic, version 1, count 1, quorum 1,2); they match the code.
- **Not in the submission:** the root manifest, lock and vendor tree; the `board`, `election`, `proof`, `tools`, `trace` and fixture programs; the relation README; any top-level README or paper; the LICENSE file. I did not consult the GitHub repository.

## Findings on the requested checks

1. **Seeds and randomness: holds.** `run_demo` draws the session, six 64-byte key seeds, sharing slopes, encapsulation coins, nonces and all permutations from one `/dev/urandom` stream. There is no fixed seed on the demo path, and setup rejects repeated key IDs.
2. **Shuffle: holds by reading.** Every stage draws a fresh descending Fisher–Yates permutation from an unbiased rejection sampler and emits each pinned row exactly once. No option bypasses it.
3. **Duplicate-header preflight: holds for mixer boards.** `preflight` reads exactly `count` rows, rejects short or long boards, and checks the whole board before any coin is drawn or key used. It covers each mixer's own layer on boards 0–2; the terminal board is not deduplicated, and the terminal claim does not need it.
4. **Pinned re-read: holds.** `mix` and `write_terminal` compare SHA-384 of the whole re-read row with its first-pass pin before decapsulating or requesting an opening.
5. **Binding: holds.** The root is SHA-384 over a domain tag, the 335-byte header and the rows in order. Every header byte is checked or hashed and all widths are fixed, so the encoding is injective. It covers version, count, quorum, session, all six key IDs and the unselected trustee's slot.
6. **Two-of-three pairs: holds.** The interpolation is right for 12, 13 (129 is the inverse of 2 mod 257) and 23. Slot, role and evaluation point are indexed consistently in `form_cast`, `check_row` and the opening callback.
7. **Canonical and limited inputs: holds.** The verifier enforces count 1–100,000, ordered pairs, distinct key IDs, exact widths, no truncation or trailing bytes, share symbols below 257, and a label of 1–3 with 29 zero symbols. It prints nothing before the root check passes. The root argument accepts upper-case hex and `-n` accepts a leading `+`; neither matters.
8. **Atomic publication: holds.** `publish_new` writes a private temporary file in the destination directory, syncs it and renames without replacement. A failed writer or name collision discards it.
9. **Transport versus proof gates: holds.** `cast_proofs_verified` and `shuffle_proofs_verified` are hard-coded `false`, and the help text and vector README say the same. The terminal root is a flat hash, separate from the relation's Merkle board roots, and nothing in scope links terminal rows to casts.
10. **Unique tally: holds as bounded.** Under SHA-384 collision resistance the root fixes header and rows, and each row's commitment fixes the 64-byte opening, so AES-GCM's lack of key commitment does not matter. At most one archive, byte for byte, verifies under a given root, hence one quorum and one count vector.
11. **No Go or Python: holds for the listed files.** None invokes either, and the lock names no C, Go or Python build dependency.

## Overclaims challenged

- **"Independent" verification.** `verify` is secret-free and a separate process, but it shares `check_row`, `open_record` and every crate version with the writer. The only cross-implementation evidence is the one-ballot pair-12 vector, from an earlier prototype that is not in the submission.
- **Root precondition.** The demo prints its own root after release, and the bench calls it an "external root". Openings are not bound to row position, count or root, so a root chosen after openings exist assures nothing.
- **"Verified" openings.** This shows the openings match the senders' commitments and decrypt to canonical shares. It does not show that trustees produced them (nothing is signed, and a sender knows its own openings) or that they equal the decapsulated secret.
- **Unique is not correct.** The claim is per root and per named pair. The third share is never checked, so a malformed cast could open differently under another pair.
- **Collision resistance covers uniqueness only.** Secrecy and unlinkability rest on ML-KEM, HKDF, AES-GCM and separated honest roles. The demo holds all six keys in one process and demonstrates no privacy.
- **Shuffle and randomness.** These are properties of honest code and are invisible in the archive.
- **Atomic is not durable.** The parent directory is not synced, the published file stays owner-only, and a killed process can leave a private temporary file.
- **Fail-closed means abort.** One malformed or duplicate-header row stops a stage; no liveness is shown.
- **Vector README.** The root file is 96 hex digits encoding a 48-byte digest, and the digest covers the whole header, not just "board and quorum".
- **Performance.** No bench output is attached, the bench uses pair 12 only, and `working_board_peak_bytes` is computed, not measured.

## Defects and precise fixes

None is a release condition. The first two are defects in the test evidence, not the code.

1. **`changed_row_between_reads_discards_private_work` does not isolate the pin check.** Its flipped byte is in the commitment field, which the envelope check rejects with the same error string, so the test passes with the pin comparison removed. Fix: have the existing hook overwrite row 0 with row 1's valid bytes and assert rejection.
2. **No test reaches "terminal board changed after freezing".** Fix: use a `Read + Seek` double that swaps two valid rows after the first pass, and assert that error with zero opening callbacks.
3. **No test covers `permutation` or its application.** Fix: add a known-answer test from a fixed coin stream, and assert that output row k is the opening of input row p[k].
4. **Golden mutations miss root-only header fields.** Fix: flip one byte of a mixer key ID and of the unselected trustee's key ID and assert "terminal board root mismatch". Add vectors for pairs 13 and 23 and for more than one ballot.
5. **`publish_new` durability.** Fix: sync the parent directory after `persist_noclobber`, and set or document the published file mode.
6. **Randomness source.** Fix: read through `getrandom` (already in the lock) so Linux waits for a seeded pool, or document the `/dev/urandom` caveat.
7. **Wording.** Fix: rename the bench's "external root" to "self-issued root" and correct the vector README as above.

## Material limitations

- Every "holds" comes from reading; hashes, checksums, the vector body and the test log are unconfirmed by me.
- Third-party crates (notably `ml-kem` 0.3.4, `aes-gcm`, `hkdf`, `sha2`, `tempfile`) are assumed to behave as their call sites imply.
- I did no constant-time or zeroisation audit; seeds, shared secrets, openings and permutations are not wiped.
- `./run.sh kem` first compiles the root package, whose manifest and vendored dependencies I have not seen. The KEM crate builds with `--locked` from crates.io, not offline. The build assumes rustup and is Unix-only.
- The relation's `evaluate`, Merkle and journal code was read but not assessed as a proof system; no guest, host or receipt verifier is in scope.
- Tests reach five ballots at most; the 100,000-ballot limit is untested in the attached evidence.
- No written wire specification is attached; the code and one vector are the specification.

**Verdict: PASS**
