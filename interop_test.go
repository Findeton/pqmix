package main

import (
	"bytes"
	"crypto/mlkem"
	"crypto/sha512"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Point PQMIX_RUST_FIXTURE at a two-ballot synthetic directory from
// "pqmix-fixture board 2 DIR". This intentionally uses the private test
// seeds and openings. An election verifier never consumes them.
func TestRustFixtureInteroperability(t *testing.T) {
	dir := os.Getenv("PQMIX_RUST_FIXTURE")
	if dir == "" {
		t.Skip("set PQMIX_RUST_FIXTURE to the two-ballot Rust fixture")
	}
	read := func(group, name string, size int) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, group, name))
		if err != nil {
			t.Fatal(err)
		}
		if len(b) != size {
			t.Fatalf("%s/%s: got %d bytes, want %d", group, name, len(b), size)
		}
		return b
	}
	const n = 2
	session := read("public", "session.bin", 32)
	keys := read("public", "keys.bin", 6*mlkem.EncapsulationKeySize1024)
	seeds := read("private", "seeds.bin", 6*mlkem.SeedSize)
	var roles [6]layer
	for i := range roles {
		dk, err := mlkem.NewDecapsulationKey1024(seeds[i*mlkem.SeedSize : (i+1)*mlkem.SeedSize])
		if err != nil {
			t.Fatal(err)
		}
		pk := dk.EncapsulationKey().Bytes()
		if !bytes.Equal(pk, keys[i*len(pk):(i+1)*len(pk)]) {
			t.Fatalf("recipient %d public key", i)
		}
		kind := "mixer"
		if i >= 3 {
			kind = "trustee"
		}
		roles[i] = layer{
			recipient: recipient{size: mlkem.CiphertextSize1024, publicDigest: sha512.Sum384(pk), decap: dk.Decapsulate},
			domain:    roleDomain("mlkem1024", kind, i%3), salt: session,
		}
	}
	suite, err := suiteByName("mlkem1024")
	if err != nil {
		t.Fatal(err)
	}
	shareWidth := finalRowWidth(suite) / 3
	width := 3*shareWidth + 3*roles[0].overhead()
	board := read("public", "board-0.bin", n*width)
	for stage := 0; stage < 3; stage++ {
		nextWidth := width - roles[stage].overhead()
		next := read("public", fmt.Sprintf("board-%d.bin", stage+1), n*nextWidth)
		expected := make(map[string]int, n)
		for i := 0; i < n; i++ {
			expected[string(next[i*nextWidth:(i+1)*nextWidth])]++
		}
		for i := 0; i < n; i++ {
			inner, err := roles[stage].open(board[i*width : (i+1)*width])
			if err != nil {
				t.Fatalf("stage %d: %v", stage, err)
			}
			if expected[string(inner)] == 0 {
				t.Fatalf("stage %d: output disagrees", stage)
			}
			expected[string(inner)]--
		}
		board, width = next, nextWidth
	}
	var supplied [3][]byte
	for i := range supplied {
		supplied[i] = read("private", fmt.Sprintf("open-%d.bin", i), n*64)
	}
	var counts [3]int
	for row := 0; row < n; row++ {
		var shares [3][]byte
		for i := range shares {
			start := row*width + i*shareWidth
			part := board[start : start+shareWidth]
			own, err := roles[3+i].opening(part)
			if err != nil || !bytes.Equal(own[:], supplied[i][row*64:(row+1)*64]) {
				t.Fatalf("row %d trustee %d opening: %v", row, i, err)
			}
			shares[i], err = roles[3+i].publicContext().verifyOpening(part, own)
			if err != nil {
				t.Fatal(err)
			}
		}
		// Reconstruct with all three independently chosen quorums.
		var canonical [payloadBytes]byte
		for _, pair := range []quorum{{1, 2}, {1, 3}, {2, 3}} {
			i, j := int(pair[0]), int(pair[1])
			got, err := recover(i, j, shares[i-1], shares[j-1])
			if err != nil {
				t.Fatal(err)
			}
			if pair == (quorum{1, 2}) {
				canonical = got
			}
			if got != canonical {
				t.Fatalf("row %d quorum %v disagrees", row, pair)
			}
		}
		choice := int(canonical[0]) - 1
		if choice < 0 || choice >= len(counts) || canonical != makeLabel(choice) {
			t.Fatal("noncanonical Rust ballot")
		}
		counts[choice]++
	}
	if counts != [3]int{1, 1, 0} {
		t.Fatalf("unexpected Rust-fixture tally %v", counts)
	}
}
