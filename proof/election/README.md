# Rust phased synthetic election

`pqmix-election` is the stateful entry point for an authenticated fixed board. Registration, proposals, admission, the three one-use mixer operations and two-trustee release are distinct commands. It invokes the pinned Rust relation generator, proof host, board auditor and opening verifier. The compile-time guest image ID and exact public journals bind the real receipt checks.

## Run one complete local election

Use Rust 1.96.0 on a Unix filesystem with working exclusive file locks, directory fsync and atomic same-volume rename. Build the pinned proof host, combined guest and local `r0vm` first. On Apple Silicon the proof instructions authenticate the v3.1.0 release archive containing `r0vm`. Set `PQMIX_PROOF_BUILD` to the absolute finished build directory if it differs from the sibling `proof-work` directory. The local prover receives the private witness. [Proof build](../README.md)

Run this block from the repository root in one shell. The example explicitly accepts local synthetic candidate pins. It starts separate authority and role directories under an owner-only temporary directory. One ballot requires four real proofs. Two ballots require eight. Full STARK generation can take many minutes for one operation.

```sh
set -eu
REPO="$(pwd -P)"
BUILD="${PQMIX_PROOF_BUILD:-$REPO/../proof-work}"
BUILD="$(cd "$BUILD" && pwd -P)"
RUN="$(mktemp -d "${TMPDIR:-/tmp}/pqmix-election.XXXXXXXX")"
RUN="$(cd "$RUN" && pwd -P)"
chmod 700 "$RUN"
cd "$RUN"
export CARGO_TARGET_DIR="$RUN/target"
export PQMIX_R0VM="$BUILD/tools/r0vm" RAYON_NUM_THREADS=2
unset RISC0_DEV_MODE
cargo +1.96.0 build --locked --release --manifest-path "$REPO/proof/election/Cargo.toml"
cargo +1.96.0 build --locked --release --manifest-path "$REPO/proof/board/Cargo.toml"
cargo +1.96.0 build --locked --release --manifest-path "$REPO/kem/Cargo.toml"
cargo +1.96.0 build --locked --release --features fixtures --bin pqmix-fixture \
  --manifest-path "$REPO/proof/relation/Cargo.toml"
BIN="$CARGO_TARGET_DIR/release"
STATE="$RUN/state"
ROLES="$RUN/roles"
AUTH="$RUN/synthetic-authority"
mkdir -m 700 "$AUTH"
N=1
election() {
  "$BIN/pqmix-election" --synthetic-pins --board "$BIN/pqmix-board" \
    --fixture "$BIN/pqmix-fixture" --prover "$BUILD/host-target/release/pqmix-proof" \
    --guest "$BUILD/pqmix-guest.bin" --opener "$BIN/pqmix-kem" "$@"
}
election register "$STATE" "$ROLES" --count "$N" > "$AUTH/registration.json"
election propose-casts "$STATE" --pins "$AUTH/registration.json" > "$AUTH/casts.json"
election admit-casts "$STATE" "$STATE/proposals/casts" --pins "$AUTH/casts.json"
PRIOR="$AUTH/casts.json"
for S in 0 1 2; do
  NEXT="$AUTH/stage-$S.json"
  election mix "$STATE" --stage "$S" --role "$ROLES/mixer-$S" --pins "$PRIOR" > "$NEXT"
  election admit-stage "$STATE" "$STATE/proposals/stage-$S" --stage "$S" --pins "$NEXT"
  PRIOR="$NEXT"
done
election inspect "$STATE/accepted/stage-2" --count "$N" --last-board 3 --quorum 12 > "$AUTH/final.json"
election release "$STATE" --first-trustee "$ROLES/trustee-0" --second-trustee "$ROLES/trustee-1" \
  --pins "$AUTH/final.json"
election verify "$STATE/released" --pins "$AUTH/final.json"
```

`register` generates six fresh independent Rust ML-KEM-1024 role keys, three pre-registered tag-key commitments and an ordered fixed set of synthetic credential handles. It creates no ciphertext and computes no future shuffle or trustee opening. `propose-casts` checks the registered keys and exact slots first. It draws fresh synthetic choices or accepts a private `--choices FILE` containing exactly N bytes in 1 through 3, in registered slot order. Fresh randomness supplies keys, casts and honest whole-board permutations. Deterministic replay is available exclusively through the separately labeled diagnostic fixture. Neither mode establishes voter anonymity. The phased controller has no master-seed input. [Role operations and fixture](../relation/README.md)

For `propose-casts` and `mix`, an optional `--receipt-cache DIR` supplies untrusted public receipt files indexed by slot. The honest role still generates its actual phase data and exact journals after the normal gates. Each cached file must pass the pinned Rust verifier on that exact journal and the independent full-board verifier before publication. A present invalid receipt aborts the phase. A missing receipt triggers fresh proof generation unless `--cache-only` was selected. In cache-only mode a miss aborts and no proving subprocess starts. The publisher cannot substitute a receipt for a different image, phase, board or journal.

## What authenticates a phase

An authority must independently establish the policy, identities and authority of credential holders, authenticated slot assignments, admission attempts, each freeze, and the selected release pair. Every mutation consuming ballots requires exactly the given registration digest and a separate fixed-slot digest. The latter is SHA-384 of the ASCII domain `pqmix/board/v1/credentials`, session, four-byte big-endian count and ordered 32-byte handles. A cast receipt demonstrates formation under the labelled slot, subject to the proof-system assumptions. An ideal authenticated board, voter authentication and rollback-resistant authority records are external prerequisites. [Board statement and canonical pins](../board/README.md)

The authority file has fields `authority`, `count`, `roster`, `slots`, `casts`, three `stages`, four positional `roots`, `chain`, `quorum` and `terminal_root`. Digest fields hold 96 hex digits. At registration, later-phase fields can hold null. An independently authenticated pin record uses `authority="externally-authenticated"`. Someone authorized to deliver these values must authenticate them before local use. A declaration in a JSON file conveys no authority by itself. The controller rejects pin files located inside submitted evidence or the local state. Its own `inspect`, registration and proposal outputs always say `synthetic-self-pinned` and require the explicitly enabled `--synthetic-pins` mode. The sample keeps these values outside the election directory solely to reproduce local consistency.

`adopt-registration STATE REGISTERED_BUNDLE --pins AUTH_FILE` installs an already authenticated public registration without generating or accessing any secret keys. An external mixer or voter may supply a candidate bundle to `admit-stage` or `admit-casts`. The controller takes only the allowlisted new phase members from its `public/` and `receipts/` folders. It reconstructs all earlier data from local immutable admissions. An observer receives a single complete released public-plus-receipts bundle, its separately authenticated pins, and absolute paths to trusted verifier programs.

## Gate order and key retirement

1. The board admits exactly N casts for the fixed registered handles after scanning all input headers and checking the genuine, pinned receipts. Any honest or corrupt stage proposal goes through the same admission gate. The verifier checks every prior phase again, both stage roots, the output order, every expected journal, N actual receipts and stage-wide tag uniqueness. The header-digest scan covers each nonterminal list. An externally proposed stage has no authority to cause local decryption.
2. An honest mixer records its session, registered key roster, stage and first authorized positional predecessor root in its own private role directory. It fsyncs that single-use record before scanning the predecessor. It makes a private bounded snapshot, rechecks all accepted casts and every earlier stage, the authorized positional roots and header uniqueness, then calls the private Rust mixer. The mixer performs one private permutation and one decapsulation pass. The full successor, journals and genuine receipts stay in private staging until the new stage passes and one atomic directory rename publishes it as a proposal. The board still requires a separate authenticated successor before it admits that proposal.
3. An honest trustee runs only after all casts, all three stages, the chain digest and the quorum-specific terminal digest match. The controller hashes the final ciphertexts with the authenticated quorum before invoking either selected trustee. Each chosen role records its one use. The Rust opening verifier checks the two openings and the complete tally against the same final rows and root. A single rename publishes the entire public terminal bundle. A third private key is unnecessary.
4. A fsynced global in-flight marker and a kernel writer lock serialize every irreversible attempt. On success the controller commits the complete immutable result before clearing that marker. A crash around the atomic rename can leave the whole already-verified result visible or none of it. A failed frozen candidate or interrupted transition ends the session. No retry on a changed candidate, mixer root or release pair can open a ciphertext. `abort STATE` explicitly stops an idle session, including one with a missing cast or proposal. The public prefix survives a stop.

The co-located setup records a managed role-directory path and separate session/key identity records. After a failed admission or successful release it unlinks the known synthetic secrets of these registered local roles. A custodian can run `retire-role STATE ROLE --role-index I` against a terminal state, with mixer indices 0–2 and trustee indices 3–5. After a crash, run `retire STATE` to remove interrupted private staging and finish local cleanup. An active writer holds the OS lock, so cleanup cannot interrupt an in-progress operation. Unknown files and previously committed public data remain available. An unavailable remote role needs its own custodian to retire its key. Possession of a copy of the secret, restoring a pre-use state, a forked custody store, backups, flash remanence and physical secure erasure remain outside these local guarantees.

Successful private operations print only one phase result. Their low-level stdout, stderr, per-row timings, witness indices and exact cycle counters stay off the phase interface. A rejection of a frozen private operation reports the phase and permanent stop. Private-host process, filesystem and access timing remain in the paper’s H2 assumption. Direct composite receipts disclose segment count and boundary-state commitments. No concrete post-quantum anonymity theorem or 128-bit claim for this implementation follows from successful execution. The direct Rust proof host and native role primitives are trusted private research tools. Exposing those primitives or roles’ secret directories would bypass the orchestrator.

Run the Rust conformance suite with `cargo +1.96.0 test --locked --release --manifest-path "$REPO/proof/election/Cargo.toml"` from the isolated build directory. Negative gate tests never accept a mock receipt. A separately generated diagnostic ciphertext fixture or an earlier native measurement is not a completed run of this phased protocol.
