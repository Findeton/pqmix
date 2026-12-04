# Cast and mixer-row relations

`pqmix_relation::evaluate(witness)` consumes one complete binary witness and returns the exact public bytes to commit in the guest journal. The public verifier derives its expected bytes from the externally authenticated roster, registered credential handles and frozen boards. A cast journal binds a well-formed ballot to a public handle and slot. Voter authentication and authorization to write that slot require an external admission system. The fixture generates synthetic handles. Native evaluation checks consistency for one witness.

## Staged native roles

The Rust election controller calls four native operations in sequence. It first authenticates the public registration and registered slots. Before each mix it must accept the preceding casts or stage. Before requesting trustee openings it must accept the complete three-stage chain and the selected quorum. The commands below operate on the caller's frozen local snapshots and create private staging outputs. The public observer verifies the candidate journals and receipts independently. The controller owns admission, publication and the one-pass session policy. [Election entry point](../election/README.md)

| Operation | Output |
| --- | --- |
| `protocol-prepare N NEW_PRIVATE_WORK NEW_REGISTRATION` | Registers N synthetic handles, six independently generated ML-KEM key pairs and three blinded mixer tag commitments. The public directory contains `session.bin`, `keys.bin`, `tag-commitments.bin` and `credentials.bin`. Private role directories are `mixer-S/{seed.bin,tag-key.bin,blind.bin}` and `trustee-T/seed.bin`. |
| `protocol-cast FROZEN_REGISTRATION NEW_CAST_STAGE [PRIVATE_CHOICES]` | Uses only the public registration to produce `public/board-0.bin`, `public/cast-I.journal`, `private/cast-I.witness` and a `READY` marker. Default synthetic votes are independent draws from 1, 2, 3. A private choices file may supply one admissible byte per registered slot. |
| `protocol-mix S MIXER_ROLE_DIR FROZEN_SNAPSHOT NEW_STAGE` | Checks the designated mixer key, tag-key opening and predecessor header uniqueness. It decapsulates its own layer, authenticates and permutes the records, and assembles witnesses against the two ordered roots. It emits `public/board-(S+1).bin`, `public/row-S-O.journal`, `private/row-S-O.witness` and `READY`. |
| `protocol-release T TRUSTEE_ROLE_DIR VERIFIED_FINAL_SNAPSHOT NEW_OPENINGS` | Opens only T’s own inner envelope on each final row and checks the authenticated share’s F257 encoding. It returns exactly N 64-byte openings in final order. The controller requests this operation for the chosen two trustees. |

Each normal invocation uses fresh OS randomness for any keys, credentials, commitment blindings, encapsulation coins, nonces, independent slopes or shuffle indices it needs. Uniform choices, slopes and the Fisher–Yates shuffle use rejection sampling. Registration generates no ballots or openings. Casting constructs a recipient envelope six times, performs no mix-stage decryption and writes no trustee opening table. Mixing needs one mixer’s private directory. A release needs one trustee’s private directory. The local simulation runs under one Unix account with private directories (mode 0700) and files (0600). It does not provide physical isolation between independently operated roles.

Each producer requires fresh output paths. It prepares files in private sibling directories and installs the complete result after checking all its records. The final trustee table is linked into its destination only after all rows authenticate. An interrupted process may leave an empty reservation or an unpublished private staging directory. Grouped registration installs role material before publishing the completed public registration. The input limit is 100,000 slots. Measuring a complete phased proof run at that limit remains open. The native mixer streams complete records from disk and retains indexed digests, the current stage’s key openings, the permutation and two Merkle trees in memory.

The standalone `cast`, `row` and `board` commands below are offline diagnostics. Their full-chain fixture intentionally constructs future boards and their witnesses at once. They do not enforce the live phase boundaries. The frozen guest accepts the same relation for data from either native producer.

## Run the offline synthetic fixtures

Use a Unix host with Rust 1.96.0. Start in the repository root. The working directory below isolates this crate's locked dependencies from the legacy vendored Cargo configuration.

```sh
repo=$(pwd -P)
work=$(mktemp -d)
cd "$work"
export CARGO_TARGET_DIR="$work/target"
cargo +1.96.0 test --locked --release --features fixtures --manifest-path "$repo/proof/relation/Cargo.toml"
cargo +1.96.0 build --locked --release --features fixtures --manifest-path "$repo/proof/relation/Cargo.toml"
fixture="$CARGO_TARGET_DIR/release/pqmix-fixture"
"$fixture" board 3 example
"$fixture" cast cast.witness cast.journal
"$fixture" row row.witness row.journal
```

`board N NEW_DIR` accepts 1 through 64 ballots and generates all casts, three independently permuted mixer stages, and all final trustee openings. It writes the `READY` marker after generation finishes. The standalone `row` command generates 100,000 full six-encapsulation casts, hashes the cast and first-peel boards, checks that each board's 1,568-byte KEM headers have distinct SHA-384 digests, and returns one first-stage witness at public output position 45,678. It keeps a single selected ballot and arrays of digests. Each Merkle path has 17 siblings. This command prepares one native witness. Proving and verifying that row, or verifying a complete election's receipts, are separate measurements.

**Both offline fixture seed modes make no voter-privacy claim.** A public rule assigns `choice = 1 + (cast slot mod 3)`. After the final rows open, each published choice reveals its original cast slot modulo three. For N ≤ 3 the choices reveal the entire final-to-cast permutation. This holds for fresh and replayed coins alike. The composite receipts also expose their segment count and per-segment claims about the initial and final machine states. The fixture has no bound on additional leakage from those claims or witness-dependent execution lengths, and establishes no quantitative quantum security level.

By default, the generator draws 32 fresh OS bytes. A final positional argument may name a file of exactly 32 bytes for reproducible synthetic vectors. Domain-separated HMAC-SHA-384 streams supply fixture key seeds, per-cast coins and per-stage permutations. Slopes in F257 and Fisher–Yates indices use rejection sampling. A shared fixture seed reproduces every private vote opening, mixer permutation and key. Keep fresh experiment secrets and witness files in the private workspace.

The full fixture writes these files. `I`, `S`, `O` and `T` are zero-based decimal indices.

| File in fixture directory | Bytes |
| --- | --- |
| `public/session.bin`, `keys.bin`, `tag-commitments.bin`, `credentials.bin` inside `public/` | 32, 6 × 1,568, 3 × 48 and N × 32 respectively |
| `public/board-B.bin` | N raw records in board order. Widths for B = 0, 1, 2, 3 are 10,044, 8,400, 6,756 and 5,112 |
| `public/cast-I.journal`, `public/row-S-O.journal` | 173 and 290 respectively |
| `private/cast-I.witness`, `private/row-S-O.witness` | Native guest inputs below |
| `private/seeds.bin` | Six ML-KEM key-generation seeds of 64 bytes each |
| `private/open-T.bin` | N trustee-specific 64-byte openings in final board order |

The six keys, key IDs, and cast randomness records are ordered mixer 0, 1, 2, then trustee 0, 1, 2. The complete fixture locally prepares all three potential terminal opening files. The election publisher selects two trustees for the release.

The standard-conformance test replaces one fixture encapsulation with NIST ACVP ML-KEM-1024 group 3, test 51. It checks the full 1,568-byte outer KEM ciphertext and the 64-byte opening derived from NIST's expected shared secret. The 3,200-byte public vector in `tests/data` concatenates the source fields `ek || m || k || c`. [NIST's pinned ACVP prompt and expected results](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203)

## What the guest checks

For a cast, the private payload is 30 bytes. The first byte must be 1, 2 or 3 and the other 29 must be zero. For each byte `v[j]` there is a slope `a[j]` between 0 and 256. The share at trustee coordinate `x = 1, 2, 3` consists of the 30 canonical unsigned little-endian 16-bit encodings of `(v[j] + x*a[j]) mod 257`. The guest validates all six public-key encodings. For each of six records it executes `ML-KEM.Encaps_internal` on the corresponding 32-byte witness value. Uniform coins and independent slopes are properties of honest generation. The cast relation checks the values and computations. [FIPS 203 §6.2, Algorithm 17](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) · [RustCrypto ml-kem 0.3.4](https://docs.rs/ml-kem/0.3.4/ml_kem/struct.EncapsulationKey.html)

Each record uses a 1,568-byte KEM ciphertext `c`. Let `H` denote SHA-384 and `field(v)` a four-byte big-endian length followed by the bytes of `v`. `id=H(public_key)`. The role is ASCII `pqmix-research-envelope-v1/mlkem1024/mixer/S` or `pqmix-research-envelope-v1/mlkem1024/trustee/T`. For a 32-byte election session and a 12-byte nonce the exact record is

```text
ctx = H("pqmix/committed-envelope/v1/context" || field(session) || field(role) || field(id) || field(c))
K || R = HKDF-SHA384(ikm = KEM shared secret, salt = session,
                      info = "pqmix/committed-envelope/v1/derive/" || ctx, length = 64)
u = H("pqmix/committed-envelope/v1/commit" || ctx || K || R)
record = c || u || nonce || AES-256-GCM(K, nonce, plaintext, aad = ctx)
```

The GCM output includes the complete 16-byte tag. The cast concatenates the three encrypted trustee shares and then wraps the result with mixer 2, mixer 1 and mixer 0. A mixer-row witness presents the 64-byte `K || R` opening, one predecessor record, two authenticated positions and the tag-key opening for that stage. The guest checks `u`, verifies GCM authentication, hashes the resulting successor record and computes a nullifier from the predecessor index. Cast certification and authenticated board continuity establish how the KEM header and commitment arose. A row alone proves the opening relation. The row calculation performs no ML-KEM decapsulation.

## Public encoding

ASCII literals below have no terminator. The eight-byte journal magic `PQMXJ01\0` and witness magic `PQMXW01\0` each end in one zero byte. All counts, indices and slots use four-byte unsigned big-endian encoding. Board and stage numbers use one byte. The 32-byte credential is an opaque public identifier. `||` denotes concatenation with no implicit separators.

```text
tagCom[S] = H("pqmix/proof/v1/tag-key" || session || S || secretKey32 || blind32)
roster = H("pqmix/proof/v1/roster" || session || six_key_ids || three_tagCom)
leaf(B,N,i,row) = H("pqmix/proof/v1/leaf" || session || B || N || i || H(row))
pad(B,N,i)      = H("pqmix/proof/v1/pad" || session || B || N || i)
node(L,R)      = H("pqmix/proof/v1/node" || L || R)
tag = HMAC-SHA384(secretKey32, "pqmix/proof/v1/tag" || session || roster || S || predecessorRoot || inputIndex)

castJournal = magic || "C" || session || roster || slot || credential || H(cast)
rowJournal  = magic || "R" || session || roster || N || S || outputIndex
              || predecessorRoot || successorRoot || H(successorRecord) || tag
```

For `1 ≤ N ≤ 100000`, positions `0..N-1` use real leaves. Pad positions up to the next power of two using their actual indices. At each level combine ordered adjacent digests. A one-record board has the real leaf as its root. Paths list siblings from the leaf upward. Directions derive from the respective index bits, least significant first. The tag uses the input index, so assigning the same predecessor to multiple outputs yields the same tag on one fixed stage. The public verifier must check the entire roster, one expected journal per registered slot, a full successor list of N rows at every stage, its two recomputed roots and every output digest, as well as N distinct tags within each stage.

```text
castWitness = witnessMagic || "C" || session || six_raw_keys || three_tagCom
              || slot || credential || payload30 || thirty_slope_u16le
              || six_(encapsCoins32 || nonce12)
rowWitness  = witnessMagic || "R" || session || six_key_ids || three_tagCom
              || N || S || inputIndex || outputIndex || secretKey32 || blind32
              || K32 || R32 || predecessorRecord || inputSiblings || outputSiblings
```

The parser requires `slot < 100000`, `S < 3`, each row index below N, the exact board width and exact witness length. A cast witness occupies 9,983 bytes. A row witness occupies `614 + boardWidth(S) + 96*ceil(log2 N)` bytes. The verifier must compare the entire authenticated journal, including session, credential, roster, roots and output position, to independently frozen public inputs. A single row transcript does not establish a permutation. The native fixtures exercise relations and their wire format. Establishing election-wide anonymity would require a simulation covering the published receipts, their metadata and adversarial interactions.
