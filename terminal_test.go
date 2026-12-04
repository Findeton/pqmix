package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveAndQuorums(t *testing.T) {
	algorithm := os.Getenv("PQMIX_TEST_KEM")
	if algorithm == "" {
		algorithm = "mlkem1024"
	}
	suite, err := suiteByName(algorithm)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range []quorum{{1, 2}, {1, 3}, {2, 3}} {
		t.Run(pair.String(), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "terminal")
			result, err := runDemo(5, algorithm, pair, dir, path)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			width := finalRowWidth(suite)
			if len(raw) != 335+5*(width+128) {
				t.Fatal("incorrect archive size")
			}
			if !bytes.Equal(raw[:8], []byte("PQMXKEM\x01")) || raw[8] != suite.id ||
				binary.BigEndian.Uint32(raw[9:13]) != 5 || raw[13] != pair[0] || raw[14] != pair[1] {
				t.Fatal("unexpected header framing")
			}
			// Independently pin the serialized header and ALL three encrypted shares.
			h := sha512.New384()
			h.Write([]byte("pqmix/terminal-board/v1"))
			h.Write(raw[:335])
			for i := 0; i < 5; i++ {
				offset := 335 + i*(width+128)
				h.Write(raw[offset : offset+width])
			}
			var pin [48]byte
			copy(pin[:], h.Sum(nil))
			if fmt.Sprintf("%x", pin) != result.TerminalRoot {
				t.Fatal("computed a different anchor")
			}
			public, err := verifyTerminal(bytes.NewReader(raw), pin)
			if err != nil || public != result.verification || public.Counts != [3]int{2, 2, 1} ||
				public.CastProofsVerified || public.ShuffleProofsVerified {
				t.Fatalf("unexpected result: %+v %v", public, err)
			}
			reject := func(name string, data []byte, wantPin [48]byte) {
				t.Helper()
				actual, e := verifyTerminal(bytes.NewReader(data), wantPin)
				if e == nil || actual != (verification{}) {
					t.Fatalf("%s accepted or released partial results: %+v %v", name, actual, e)
				}
			}
			changed := func(index int) []byte { other := bytes.Clone(raw); other[index] ^= 1; return other }
			reject("missing byte", raw[:len(raw)-1], pin)
			reject("trailing byte", append(bytes.Clone(raw), 42), pin)
			reject("changed opening", changed(335+width+63), pin)
			reject("changed first selected ciphertext", changed(335+(int(pair[0])-1)*width/3+suite.ciphertextBytes), pin)
			absent := 6 - int(pair[0]) - int(pair[1])
			reject("changed unreleased ciphertext", changed(335+(absent-1)*width/3), pin)
			reject("changed salt", changed(15), pin)
			badpin := pin
			badpin[4] ^= 1
			reject("different external board", raw, badpin)
			swapped := bytes.Clone(raw)
			size := width + 128
			copy(swapped[335:335+size], raw[335+size:335+2*size])
			copy(swapped[335+size:335+2*size], raw[335:335+size])
			reject("different order", swapped, pin)
			duplicated := bytes.Clone(raw)
			duplicated[14] = duplicated[13]
			reject("repeated trustee ID", duplicated, pin)
			keys := bytes.Clone(raw)
			copy(keys[47+48:47+96], keys[47:47+48])
			reject("reused role key", keys, pin)
			var stdout, stderr bytes.Buffer
			if err := cli([]string{"verify", "-in", path}, &stdout, &stderr); err == nil || stdout.Len() != 0 {
				t.Fatal("verify accepted missing pin")
			}
			if err := cli([]string{"verify", "-in", path, "-root", strings.Repeat("z", 96)}, &stdout, &stderr); err == nil || stdout.Len() != 0 {
				t.Fatal("verify accepted invalid pin")
			}
			if _, err := runDemo(1, algorithm, pair, dir, path); err == nil {
				t.Fatal("overwrote terminal artifact")
			}
			next, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(next, raw) {
				t.Fatal("existing file changed")
			}
		})
	}
}

func TestCountsQuorumsAndAtomicPublication(t *testing.T) {
	for _, n := range []int{-1, 0, maxBallots + 1} {
		if _, err := runDemo(n, "mlkem1024", quorum{1, 2}, "", ""); err == nil {
			t.Fatalf("invalid N=%d accepted", n)
		}
	}
	for _, value := range []string{"", "01", "31", "22", "14", "123", "🗳", "/:", "1A"} {
		if _, err := parseQuorum(value); err == nil {
			t.Fatal("accepted invalid quorum", value)
		}
	}
	if _, err := suiteByName("unknown"); err == nil {
		t.Fatal("unknown KEM accepted")
	}
	one, err := runDemo(1, "mlkem1024", quorum{2, 3}, t.TempDir(), "")
	if err != nil || one.Counts != [3]int{1, 0, 0} {
		t.Fatalf("single-ballot case: %+v %v", one, err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "new")
	want := errors.New("synthetic write failure")
	err = publishNew(path, func(w io.Writer) error { _, _ = w.Write([]byte("partial")); return want })
	if !errors.Is(err, want) {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Fatal("failed write left a file", files, err)
	}
}

type unusedCoins struct{ calls int }

func (c *unusedCoins) Read([]byte) (int, error) {
	c.calls++
	return 0, errors.New("unexpected shuffle RNG")
}

func TestStagePreflight(t *testing.T) {
	dir := t.TempDir()
	// Deliberately short inert headers exercise duplicate detection independent of a KEM.
	for i, tc := range []struct {
		buf    string
		reject bool
	}{
		{"ab11cd22ef33", false}, {"ab11cd22ab33", true}, {"ab11ab11ef33", true},
		{"ab11cd22ef3", true}, {"ab11cd22ef33x", true},
	} {
		path := filepath.Join(dir, fmt.Sprint(i))
		if err := os.WriteFile(path, []byte(tc.buf), 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := preflight(f, 3, 4, 2); (err != nil) != tc.reject {
			t.Fatalf("case %d: %v", i, err)
		}
		if tc.reject {
			coins := new(unusedCoins)
			tr := &trial{coins: coins}
			tr.mixers[0].size = 2
			var dst bytes.Buffer
			err = tr.mix(3, 0, 4, f, &dst)
			if err == nil || coins.calls != 0 || dst.Len() != 0 {
				t.Fatalf("case %d started permutation/opening", i)
			}
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
