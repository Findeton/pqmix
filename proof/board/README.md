# Verifying an externally authenticated ML-KEM board

Assuming witness extraction for the selected proof system and collision resistance of the board and ciphertext hashes, a successful cast audit establishes N well-formed ciphertexts, each bound to a distinct registered credential handle and its frozen slot. The cast witness uses that public handle. The registration and casting service must authenticate the voter, establish eligibility and authorize the submission in that slot before the freeze.

The observer supplies a previously registered roster digest and an independently authenticated phase digest. The roster includes the election session, six ordered ML-KEM-1024 public-key identifiers and three pre-casting commitments to the mixers’ secret tag keys. The board's authentication mechanism supplies the pins. The local verification tools and their execution environment are trusted.

## Run

Use Rust 1.96.0 and a private build directory outside the repository. From the repository root, set `repo` and `build` once, then run the build from `$build` so the legacy root Cargo configuration does not override this crate’s lock file.

```sh
repo=$(pwd -P)
build=$(mktemp -d)
cd "$build"
cargo +1.96.0 build --release --locked --manifest-path "$repo/proof/board/Cargo.toml" --target-dir "$build/target"
cargo +1.96.0 test --release --locked --manifest-path "$repo/proof/board/Cargo.toml" --target-dir "$build/target"
board="$build/target/release/pqmix-board"
```

The default `specialized-batch` profile uses two independently registered circuit identifiers. Set `CAST_CIRCUIT`, `BATCH_CIRCUIT`, `REGISTERED_ROSTER` and `SLOTS` from the authenticated registration. Obtain the requested phase anchor and terminal release root from the independent freeze authority. [Election commands](../election/README.md)

```sh
"$board" verify-casts "$PUBLIC" "$RECEIPTS" --count "$N" \
  --roster "$REGISTERED_ROSTER" --slots "$SLOTS" --anchor "$CAST_PIN" \
  --cast-circuit "$CAST_CIRCUIT" --batch-circuit "$BATCH_CIRCUIT"
"$board" verify-stage "$PUBLIC" "$RECEIPTS" --count "$N" --stage 0 \
  --roster "$REGISTERED_ROSTER" --anchor "$STAGE0_PIN" \
  --cast-circuit "$CAST_CIRCUIT" --batch-circuit "$BATCH_CIRCUIT"
"$board" verify-tally "$PUBLIC" "$RECEIPTS" --count "$N" \
  --roster "$REGISTERED_ROSTER" --slots "$SLOTS" --anchor "$CHAIN_PIN" \
  --cast-circuit "$CAST_CIRCUIT" --batch-circuit "$BATCH_CIRCUIT" \
  --terminal "$PUBLIC/terminal.pqmx" --terminal-root "$TERMINAL_PIN" --opener "$OPENING_VERIFIER"
```

`verify-chain` checks N cast proofs and three whole-stage proofs. `verify-tally` requires an externally authenticated `--terminal-root` for the selected quorum. It also checks the archive session, recipient key IDs, count, quorum, ordered terminal ciphertexts and the chosen trustees' openings. The independent Rust opening verifier must reconstruct the same quorum-specific terminal root and tally.

`inspect "$PUBLIC" --count "$N"` computes unauthenticated candidate pins. Use `--phase casts` or `--phase 0` (also 1 or 2) to inspect an individual phase. `--phase board0` through `board3` reads only the named list and returns its positional root and the roster digest. An external registration and board authority supplies the trusted pins. Before an honest mixer processes input, the orchestrator must authenticate the cast phase and each prior full stage against its frozen pins. Candidate roots alone are insufficient. The public verification interface is a successful `verify-*` exit and its final `receipt_verification=pass` line. Only a fully authenticated Rust chain can be used by the terminal certification function.

The optional native interoperability test accepts a local JSON case with `public` and `terminal` filesystem paths, integer `count`, three integer `counts`, and lowercase hex strings `roster`, `chain` and `terminal_root`. It reconstructs every candidate proof statement, matches the frozen terminal rows and checks real openings with a separate Rust process. It reports zero verified receipts. To exercise the genuine cryptographic chain, use `verify-tally` with its actual receipts.

```sh
PQMIX_BOARD_CASE="$CASE" PQMIX_BOARD_OPENER="$OPENING_VERIFIER" \
  cargo +1.96.0 test --release --locked --manifest-path "$repo/proof/board/Cargo.toml" \
  --target-dir "$build/target" native_public_fixture_and_terminal_openings -- --ignored --nocapture
```

## Public files

| File | Encoding |
|---|---|
| `session.bin` | 32 bytes |
| `keys.bin` | Six 1,568-byte FIPS 203 ML-KEM-1024 encapsulation keys, mixers then trustees |
| `tag-commitments.bin` | Three 48-byte registered stage-key commitments |
| `credentials.bin` | One distinct registered 32-byte public credential handle per cast slot, in frozen order |
| `board-b.bin` | Exactly N concatenated fixed-width rows for b = 0 through 3. Widths are 10,044, 8,400, 6,756 and 5,112 bytes. |
| `cast-i.journal` | Exact 173-byte cast journal binding session, roster, slot, credential and SHA-384 ciphertext digest |
| `cast-i.receipt` | Fixed-512 six-recipient cast argument in `receipts/` |
| `stage-s.proof` | One fixed-512 whole-stage argument in `receipts/` |
| `terminal.pqmx` | Optional finalized two-trustee public opening archive |

The full profile enforces this filename policy. It scans every audited nonterminal board for duplicate outer KEM headers. A batch verifier reconstructs the ordered predecessor and successor roots, checks the authenticated registration and verifies the selected stage's whole argument to EOF. The predicate validates every committed input opening and uses secret Waksman switches to match decrypted digests to the frozen public output order. The cast verifier expands the six ML-KEM public keys once per cast batch, including 96 matrix polynomials and six public-key hashes. Proof I/O is streamed. Each public list below 16 MiB uses an owned byte buffer. Larger lists use read-only mappings of independent, unlinked files. The verifier requests eviction after its authenticated scans, and the operating system governs physical residency. The circuit's vector of 384 digest wires per voter and other working state still grow with N.

## Size an existing synthetic board

The offline sizing example reads the six-key roster, frozen row bytes and journals. Supply the registered roster and slot pins independently. It returns each cast and stage proof's exact byte length at 512 repetitions, their sum, and the candidate stage anchors derived from these files. It reads no private fixture or proof.

```sh
cargo run --locked --release --manifest-path proof/board/Cargo.toml --example replay_specialized -- sizes PUBLIC COUNT ROSTER SLOTS
```

## Replay a one-copy fixed-board election

This is the storage-bounded conformance run. A single operator prepares synthetic role outputs and keeps one copy of every strict public proof. A separate verifier checks the whole chain before assembling the trustee archive. The final verifier needs only the public bundle, the retained synthetic pins and the trusted programs. The phased election guide exercises chronological role creation. [Phased election](../election/README.md)

From the repository root, build the binaries as shown in the phased election guide. Reuse its `REPO`, `RUN`, `BIN` and `CARGO_TARGET_DIR` variables. Build the specialist and the small replay helper from the private build directory. The selected quorum `12` names trustees one and two.

```sh
set -eu
cd "$RUN"
cargo +1.96.0 build --release --locked --manifest-path "$REPO/proof/specialized/Cargo.toml"
cargo +1.96.0 build --release --locked --manifest-path "$REPO/proof/board/Cargo.toml" --example replay_specialized
R="$BIN/examples/replay_specialized"
N=6
WORK=$(mktemp -d "$RUN/fixed-board.XXXXXXXX")
B="$WORK/bundle"
P="$B/public"
A="$B/receipts"
F="$WORK/fixture"
mkdir -p "$P" "$A"
"$BIN/pqmix-fixture" board "$N" "$F"
cp "$F/public/"*.bin "$F/public/"cast-*.journal "$P/"
"$BIN/pqmix-election" --cast-profile specialized-batch --board "$BIN/pqmix-board" \
  inspect "$B" --count "$N" --last-board 3 --quorum 12 > "$WORK/pins.json"
pin() { jq -er ".$1" "$WORK/pins.json"; }
roster=$(pin roster)
slots=$(pin slots)
"$R" sizes "$P" "$N" "$roster" "$slots" > "$WORK/sizes.json"
jq '{cast_bytes,stage_bytes,total_proof_bytes}' "$WORK/sizes.json"
```

Check that the reported total fits the scratch filesystem with room for the small board, terminal archive and other users. Keep this shell and its variables for the proof run. Each cast below uses a frozen public ciphertext and its known witness. Each mixer proves a complete stage.

```sh
i=0
while [ "$i" -lt "$N" ]; do
  "$R" cast "$P" "$N" "$roster" "$slots" "$i" "$F/private/cast-$i.witness" "$A/cast-$i.receipt"
  i=$((i+1))
done
for s in 0 1 2; do
  anchor=$(jq -er ".candidate_raw_stage_anchors[$s]" "$WORK/sizes.json")
  "$BIN/pqmix-specialized" batch prove "$P" "$N" "$s" "$roster" "$anchor" "$F/private" "$A/stage-$s.proof"
done
board() {
  command="$1"
  shift
  "$BIN/pqmix-board" --cast-profile specialized-batch "$command" "$P" "$A" \
    --count "$N" --roster "$roster" --slots "$slots" --anchor "$(pin chain)" \
    --cast-circuit "$(pin cast_circuit)" --batch-circuit "$(pin batch_circuit)" "$@"
}
board verify-chain
"$R" terminal "$P" "$N" 12 "$(pin terminal_root)" \
  "$F/private/open-0.bin" "$F/private/open-1.bin" "$P/terminal.pqmx"
board verify-tally --terminal "$P/terminal.pqmx" --terminal-root "$(pin terminal_root)" --opener "$BIN/pqmix-kem"
```

For six cyclic synthetic choices, the final command must report quorum `12`, counts `[2,2,2]` and `receipt_verification=pass`. The measured run used two separate cores for casts, removed the private fixture before the final command, and gave that process a read-only mount containing only the bundle. The public verifier needs all nine regular proof files to repeat the check on the same transcript.

## Privacy of the synthetic fixture

The full-election fixture assigns zero-based cast slot `i` the public choice `1 + (i % 3)` in both fresh-seed and replay modes. A final row's public openings therefore disclose its original slot modulo three. With at most three voters they identify the entire input-to-output permutation. The fixture is an integrity and interoperability test.

For the two historical row-proof policies, each direct RISC Zero composite receipt publishes the segment count and per-segment claims containing state commitments. This implementation has no established proof that receipt lengths, metadata and commitments hide a swap of honest votes. A proving host sees its private witnesses. Every row witness in a stage contains the same private tag key. Disclosure of even one such witness lets its recipient match every published output tag to the corresponding input slot in that stage. The concrete receipt backend has no established end-to-end voter anonymity theorem or 128-bit security estimate. See the [proof profile and its security assumptions](../README.md).

## Historical per-row stage argument

Fix an authenticated predecessor of N slots, an authenticated successor of N slots, and a registered commitment for the stage. Suppose an accepting row proof yields a satisfying witness, the extracted Merkle openings identify the authenticated ciphertext at each predecessor slot, and the extracted openings of the registered tag-key commitment use the same key. Each verified successor slot then has a predecessor index in the range 0 through N−1 and the certified unwrap of that input. Two witnesses using the same predecessor index produce the same tag, because the tag includes the stage, roster, predecessor root and input index, and has no input depending on the successor slot. The global distinct-tag test therefore forces N distinct entries in a set of size N. Every predecessor index appears exactly once. A tag collision between distinct indices leads to rejection.

For the computational version, using an accepting receipt as a source of a witness requires the proof-system assumption stated in the paper. Binding is needed against the relevant quantum adversary. The proof system's quantum security and the separate anonymity theorem require additional assumptions.

## Synthetic observer measurements

The Rust-only `inspect_profile` example generates real ML-KEM casts and three native shuffles, then times a separate `pqmix-board inspect` process with the Rust `pqmix-tools measure` utility. The supplied public benchmark seed determines all encryption keys, ballots, permutations and tag commitments. Its only purpose is repeatable structural measurement. The fixture carries zero cast or row receipts and no trustee openings. The meter records CPU, wall time, resident memory and available process-footprint samples. The output also fingerprints the three executables, their relevant sources, and the actual observer argument vector. A repeat with the same seed and size can check the candidate roots. Authentication for an election still requires pins from an independent authority.

```sh
cargo +1.96.0 build --release --locked --manifest-path "$repo/proof/board/Cargo.toml" \
  --target-dir "$build/target" --example inspect_profile
"$build/target/release/examples/inspect_profile" --count 1000 \
  --seed 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  --observer "$board" --meter "$PQMIX_TOOLS" --scratch "$build" --output "$build/scan-1000.json"
```

The example removes its temporary lists after the scan and keeps the new JSON report. A 100,000-ballot run temporarily stores 3,034,409,584 bytes and requires at least two additional GiB of free disk before starting. Generation, compilation, receipt verification and trustee opening are outside the reported scan time.

## Authentication digests

Write H for SHA-384 and | for concatenation. All integer counts and indices occupy four bytes in big-endian order except the single-byte stage and board number. Every quoted string below is ASCII with no terminal zero.

```text
roster = H("pqmix/proof/v1/roster" | session | keyID[0] | ... | keyID[5]
           | tagCommit[0] | tagCommit[1] | tagCommit[2])
keyID[j] = H(canonical ML-KEM public key j)
creds = H("pqmix/board/v1/credentials" | session | N | credentials.bin)
casts = H("pqmix/board/v1/casts" | roster | N | creds | root[0])
stage[s] = H("pqmix/board/v1/stage" | roster | N | s | root[s] | root[s+1])
chain = H("pqmix/board/v1/chain" | roster | N | creds | root[0] | root[1]
          | root[2] | root[3])
```

The expressions above are the historical base digests. Write P for the phase name as ASCII (`casts`, `stage0` through `stage2`, or `chain`). The full phase anchor is H(`pqmix/board/v1/specialized-batch-phase` | cast ID | batch ID | 512 as a two-byte big-endian integer | byte length of P as four-byte big-endian | P | base digest). The hybrid uses domain `pqmix/board/v1/specialized-cast-phase` and omits the batch ID from that encoding. The raw positional roots retain their published meaning.

The historical relation specifies all Merkle and per-row proof-journal encodings. Its hidden input index is constrained to the path position, and the shuffle tag input includes the predecessor root. The output slot is bound in the statement and excluded from the tag input. This is essential for a repeated predecessor slot to produce a repeated tag.

## Reading a historical publication

Use `--cast-profile risc0` and the trusted absolute `--verifier` path for the historical all-guest profile. Omit both specialized circuit IDs. The hybrid uses `--cast-profile specialized`, the registered `--cast-circuit` and, for cast or chain verification, `--slots`. Its stages require the RISC Zero verifier. Both historical modes publish one 290-byte `row-S-O.journal` and one guest receipt per output position. The full profile rejects such files and accepts one `stage-S.proof` per stage. [Historical proof profile](../README.md)
