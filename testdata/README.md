# Public ML-KEM terminal format vector

`terminal-mlkem1024-n1.pqmx` is the archived 5,575-byte, one-ballot format sample. Choice 1 is opened by trustee pair 12. It contains all three terminal encrypted shares and exactly two permitted ephemeral openings. The companion file contains 96 hexadecimal digits encoding its fixed 48-byte terminal root. That digest covers the complete 335-byte header and all three encrypted shares in each ordered row. SHA-256 of the complete archive is `ca82e99605c8da47ad09bdc038fcb81a22d194f264a0a759604e6d6448a7a29a`.

```sh
./run.sh kem verify -in testdata/terminal-mlkem1024-n1.pqmx -root "$(cat testdata/terminal-mlkem1024-n1.root)"
```

The Rust regression test regenerates every archived byte from its purpose-built public fixture seed, the SHA-256 of the ASCII label `pqmix public terminal format vector v1`. It generates the six ML-KEM keys, reconstructs the cast, performs the three real mixer decapsulations, publishes only the selected two final openings, and compares both the board pin and archive to their stored values. The test roles and companion pin are dedicated to this example. The archive certifies terminal-opening consistency. [Rust reproduction](../kem/tests/public_vector.rs) · [Rust public verifier tests](../kem/tests/terminal.rs)
