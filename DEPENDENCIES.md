# Third-party source provenance

The Rust crate has three direct dependencies. The constant-time selection crate was already a mandatory dependency of the curve crate. Cargo resolves nine external packages total. There are no first-party build scripts or foreign-language runtime bindings. The pinned BLS package enables groups, allocation and pairings. The application takes entropy directly from a Unix device or an explicit stream. Cargo.lock pins the entire graph to registry checksums.

| Locked upstream | Registry owner or steward | Published provenance |
|---|---|---|
| bls12_381 0.9.2, ff 0.14.0, group 0.14.0, pairing 0.24.2 | zkcrypto projects, registry owners ebfull and str4d | Both list Zcash affiliations, and one lists Colorado. The organization provides no jurisdiction in its GitHub profile. [Sources](https://github.com/zkcrypto) |
| blake2b_simd 1.0.5 | oconnor663 | The publisher's public project account lists Seattle. [Source](https://github.com/oconnor663/blake2_simd) |
| arrayvec 0.7.9 | bluss and rust-bus maintainers | The repository and release publisher are public. Their public profiles supply no verifiable jurisdiction. [Source](https://github.com/bluss/arrayvec) |
| constant_time_eq 0.4.2 | cesarb | The publisher's public project account lists Rio de Janeiro. [Source](https://github.com/cesarb/constant_time_eq) |
| rand_core 0.10.1 | dhardy and rust-random maintainers | The registry lists no individual publisher for this version. One listed owner reports Devon, UK. [Source](https://github.com/rust-random/rand_core) |
| subtle 2.6.1 | dalek-cryptography and isislovecruft | The registry publisher's public project account lists San Francisco. [Source](https://github.com/dalek-cryptography/subtle) |

On December 4, 2026 the operator checked each version's crates.io repository, publisher, owner list, license and SHA-256 against the downloaded manifest and Cargo.lock. The checked evidence did not identify a Russian- or Chinese-controlled upstream. Several projects have no published legal jurisdiction or complete control records. This is a provenance screen, and it cannot certify every project's ownership or the nationalities of individual contributors. Cargo's build environment, operating system and toolchain are additional trusts. Run `cargo tree --locked --edges normal` to reproduce the package graph.

The downloaded crate archives for all nine exact versions matched the SHA-256 values in the lock file. The OSV batch query for these crates.io package/version pairs returned no listed advisories on December 4, 2026. The upstream BLS implementation labels the library unaudited. [OSV batch-query API](https://google.github.io/osv.dev/post-v1-querybatch/) · [BLS12-381 upstream](https://github.com/zkcrypto/bls12_381)
