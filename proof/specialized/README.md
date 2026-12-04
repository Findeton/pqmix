# Specialized ML-KEM-1024 proofs

This Rust crate proves a full six-encapsulation cast or a whole mixer stage. It preserves the existing 10,044-byte ballot and 173-byte cast journal. The strict verifier fixes the relation identifier and all 512 repetitions. At the measured one-ballot roster, the cast proof takes 2.93 GB of public storage. The prover and verifier stream it. Keep synthetic scratch outside the checkout. [Results](../../SPECIALIZED-RESULTS.md) · [Proof system](ARGUMENT.md) · [Paper](../../pqmix-specialized.pdf)

## Fresh private cast and separate public verification

Run from the repository root with Rust 1.96.0, Cargo and a system linker. The first build fetches the versions in Cargo.lock. The following synthetic example uses jq to read the two enrollment digests. A real verifier needs these pins from its authenticated enrollment authority.

```sh
WORK=$(mktemp -d)
chmod 700 "$WORK"
./run.sh kem fixture protocol-prepare 1 "$WORK/roles" "$WORK/registration"
./run.sh kem specialized pins "$WORK/registration" 1 > "$WORK/registration-pins.json"
ROSTER=$(jq -r .roster "$WORK/registration-pins.json")
SLOTS=$(jq -r .slots "$WORK/registration-pins.json")
./run.sh kem specialized size "$WORK/registration" 1 "$ROSTER" "$SLOTS" 0
printf '2\n' | ./run.sh kem specialized cast "$WORK/registration" 1 "$ROSTER" "$SLOTS" 0 "$WORK/ballot"
./run.sh kem specialized verify-cast "$WORK/registration" 1 "$ROSTER" "$SLOTS" 0 "$WORK/ballot"
```

The cast reads its research choice from standard input. It samples fresh private coins, forms the ballot and publishes the row, journal and proof together under `$WORK/ballot/public`. A separate process of the same verifier implementation takes only the public registration, externally selected pins, slot and public directory. The size command checks a separately sampled clear evaluation. The `trial-` commands measure explicitly weaker repetition counts. A successful diagnostic cast verification reports `trial_proof_verified=true`, `strict_verification=false` and `proof_verified=false`. A strict verifier rejects those receipts. [Rust command](src/main.rs) · [Circuit and registered slots](src/cast.rs)

## Whole mixer stage

`./run.sh kem specialized batch --help` lists the standalone stage prover and public verifier. On fixed synthetic stage files, independently retain the roster and phase anchor before verification. The prover takes the ordered ciphertexts and private opening data. The public verifier reads the ordered ciphertext boards, pinned stage and roster, and a single proof. A complete election additionally requires all authenticated phases, the single-use mixer lifecycle and quorum-authorized release. [Stage experiments](../../SPECIALIZED-BATCH.md) · [Stateful election](../election/README.md) · [Public board verifier](../board/README.md)

## Test the election proof adapter

Run these Rust tests from the repository root. They generate small Boolean proofs, exercise both sides of the reserved SHAKE input length, and check canonical response bytes. The strict cases use 512 repetitions.

```sh
cargo +1.96.0 test --release --locked --manifest-path proof/specialized/io/Cargo.toml \
  --test files election_argument_ -- --test-threads=1 --format pretty
```

## Rebuild the paper

From the repository root, Tectonic 0.16.9 with its cached TeX bundle produced byte-identical PDFs in two separate output directories.

```sh
PAPER_OUT=$(mktemp -d)
SOURCE_DATE_EPOCH=1796342400 tectonic --only-cached --outdir "$PAPER_OUT" pqmix-specialized.tex
shasum -a 256 "$PAPER_OUT/pqmix-specialized.pdf"
```

On a first build, omit `--only-cached` to populate the local TeX bundle. The measured publication, TeX source and tables are at the repository root. [Paper PDF](../../pqmix-specialized.pdf) · [Manuscript](../../pqmix-specialized.tex) · [Measurement tables](../../specialized-measurements.tex)
