# Complete two-ballot specialized proof replay

Two existing synthetic ballots were proved against their original 10,044-byte wires. Each cast proof and each of the three whole-stage shuffle proofs used 512 repetitions. Together the five files contain **8,754,740,914 bytes of serialized proof data**. The two selected trustees were numbered 1 and 2.

The fixture generator read an OS-random master and created all four ciphertext boards, private cast witnesses and three potential trustee opening lists before this replay. The stage proofs were produced once on the same boards and reused through local hard links. Each cast proof used newly sampled proof randomness and its original private witness. A separate public process checked the five proofs against the retained registration, circuit, slot and chain pins before the replay helper read either selected opening file. A fresh observer then checked the complete public tally. Its per-phase checks and final tally pass each covered all five proofs.

The two cast proofs are 2,928,462,602 bytes each. The three shuffle proofs are 1,194,451,274, 964,429,962 and 738,934,474 bytes. The one-pass pre-opening chain check took 147.942 seconds of wall time and reached 20,955,136 bytes of Darwin maximum resident memory.

The fresh public-only election audit returned **[1, 1, 0]** in 384.593 seconds. It reached 22,085,632 bytes of sampled process-tree RSS and 26,788,488 bytes of sampled process-tree physical footprint. Compilation was excluded.

The timing, artifact lengths, SHA-256 fingerprints and public verifier output are in [the run record](specialized-batch-n2.json). The per-stage proving measurements are available in the [batch measurements](specialized-batch-measurements.json). This experiment checks retrospective consistency on a fixed synthetic board. Live role isolation, pre-election registration by an independent authority, costs for 100,000 ballots and adversarial voter anonymity require separate evidence.

## Reproduce

Use Rust 1.96.0, Bash, `jq`, and a new working directory outside this repository. Allow at least 12 GiB of free disk space for the five proofs and build products. This rerun samples a fresh fixture and fresh proof randomness. Its pins, file hashes and public-key-dependent gate counts will differ.

```bash
set -euo pipefail
repo=$(pwd -P)
w=$(mktemp -d)
export PQMIX_KEM_TARGET_DIR="$w/tools"
for program in specialized board election transport; do
  "$repo/run.sh" kem "$program" --help >/dev/null
done
"$repo/run.sh" kem fixture board 2 "$w/fixture"
cd "$w"
cargo +1.96.0 build --release --locked --manifest-path "$repo/proof/board/Cargo.toml" \
  --example replay_specialized --target-dir "$w/tools"
bin="$w/tools/release"
helper="$bin/examples/replay_specialized"
mkdir -m 700 -p bundle/public bundle/receipts retained
cp fixture/public/*.bin fixture/public/cast-*.journal bundle/public/
pub="$w/bundle/public"
receipts="$w/bundle/receipts"

"$bin/pqmix-election" --cast-profile specialized-batch --board "$bin/pqmix-board" \
  inspect "$w/bundle" --count 2 --last-board 3 --quorum 12 > retained/pins.json
roster=$(jq -r .roster retained/pins.json)
slots=$(jq -r .slots retained/pins.json)
cast_id=$(jq -r .cast_circuit retained/pins.json)
stage_id=$(jq -r .batch_circuit retained/pins.json)
chain=$(jq -r .chain retained/pins.json)
terminal=$(jq -r .terminal_root retained/pins.json)

for i in 0 1; do
  "$helper" cast "$pub" 2 "$roster" "$slots" "$i" \
    "$w/fixture/private/cast-$i.witness" "$receipts/cast-$i.receipt"
done
for i in 0 1 2; do
  "$bin/pqmix-specialized" batch pins "$pub" 2 "$i" > "retained/stage-$i.json"
  stage=$(jq -r .anchor "retained/stage-$i.json")
  "$bin/pqmix-specialized" batch prove "$pub" 2 "$i" "$roster" "$stage" \
    "$w/fixture/private" "$receipts/stage-$i.proof"
done
"$bin/pqmix-board" --cast-profile specialized-batch verify-chain "$pub" "$receipts" \
  --count 2 --roster "$roster" --slots "$slots" --cast-circuit "$cast_id" \
  --batch-circuit "$stage_id" --anchor "$chain"
"$helper" terminal "$pub" 2 12 "$terminal" "$w/fixture/private/open-0.bin" \
  "$w/fixture/private/open-1.bin" "$pub/terminal.pqmx"
"$bin/pqmix-election" --cast-profile specialized-batch --synthetic-pins \
  --pins "$w/retained/pins.json" --board "$bin/pqmix-board" --opener "$bin/pqmix-kem" \
  verify "$w/bundle"
```

The final command reads only public files, the external pin record and installed binaries. The replay helper's private fixture inputs remain outside the public bundle.
