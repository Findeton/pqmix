# Public terminal wire vector

`terminal-mlkem1024-n1.pqmx` is a 5,575-byte synthetic ML-KEM-1024 archive. Its one ballot selects choice 1 and its trustee quorum is 12. It includes the three final encrypted shares and exactly two permitted ephemeral openings. The companion file contains the fixed 48-byte SHA-384 terminal-board root in hex. The SHA-256 digest of the complete archive is `ca82e99605c8da47ad09bdc038fcb81a22d194f264a0a759604e6d6448a7a29a`.

```sh
go run . verify -in testdata/terminal-mlkem1024-n1.pqmx -root "$(cat testdata/terminal-mlkem1024-n1.root)"
```

The Rust fixture generated a dedicated one-ballot sample from the SHA-256 of the ASCII test label `pqmix public terminal format vector v1`. Python's `write_terminal` in `proof/election/run.py` framed the ML-KEM output with pair 12. Go's fixed-vector test reads the archive without the private setup. These reproducible test roles have no authority over an election. The file contains terminal consistency evidence only. [Test](../verifier_test.go) · [Fixture builder](../proof/relation/README.md)
