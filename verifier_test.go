package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublicTerminalVector(t *testing.T) {
	const expectedRoot = "c00c175449fb46a28c272b5550858b84fce09a4b0a6bd0f5f14e5d94d3f486865beaf83277a2e32f95c338be5a51d116"
	stored, err := os.ReadFile("testdata/terminal-mlkem1024-n1.root")
	if err != nil || strings.TrimSpace(string(stored)) != expectedRoot {
		t.Fatalf("fixed public root: %v", err)
	}
	var pin [48]byte
	if _, err := hex.Decode(pin[:], []byte(expectedRoot)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("testdata/terminal-mlkem1024-n1.pqmx")
	if err != nil {
		t.Fatal(err)
	}
	v, err := verifyTerminal(bytes.NewReader(data), pin)
	if err != nil || len(data) != 5575 || v.Counts != [3]int{1, 0, 0} || v.Quorum != "12" || v.TerminalRoot != expectedRoot {
		t.Fatalf("fixed synthetic terminal vector: %+v %v", v, err)
	}
	for _, tc := range []struct {
		name   string
		change func([]byte)
	}{
		{"magic", func(b []byte) { b[0] ^= 1 }},
		{"suite", func(b []byte) { b[8] = 255 }},
		{"zero count", func(b []byte) { binary.BigEndian.PutUint32(b[9:13], 0) }},
		{"excess count", func(b []byte) { binary.BigEndian.PutUint32(b[9:13], 100_001) }},
		{"count exceeds rows", func(b []byte) { binary.BigEndian.PutUint32(b[9:13], 2) }},
		{"swapped openings", func(b []byte) {
			i := len(b) - 128
			a := bytes.Clone(b[i : i+64])
			copy(b[i:i+64], b[i+64:])
			copy(b[i+64:], a)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := bytes.Clone(data)
			tc.change(bad)
			if got, err := verifyTerminal(bytes.NewReader(bad), pin); err == nil || got != (verification{}) {
				t.Fatal("unexpected terminal acceptance", got)
			}
		})
	}
}

func TestRejectNoncanonicalOpenedShares(t *testing.T) {
	trial, err := newTrial("mlkem1024")
	if err != nil {
		t.Fatal(err)
	}
	defer trial.close()
	header, err := trial.header(1, quorum{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	// Each row uses authentic encryptions, matching openings, and its own correct
	// anchor. Only the two opened field elements or reconstructed label are invalid.
	for _, tc := range []struct {
		name                   string
		first, second, padding uint16
	}{
		{"field element outside F257", 257, 1, 0},
		{"reconstructed 256", 0, 1, 0},
		{"choice outside 1 to 3", 4, 4, 0},
		{"nonzero padding", 1, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var board []byte
			var opens [2]envelopeOpening
			for i, v := range []uint16{tc.first, tc.second, 1} {
				s := make([]byte, shareBytes)
				binary.LittleEndian.PutUint16(s, v)
				binary.LittleEndian.PutUint16(s[2:], tc.padding)
				sealed, err := trial.trustees[i].seal(s)
				if err != nil {
					t.Fatal(err)
				}
				board = append(board, sealed...)
				if i < len(opens) {
					opens[i], err = trial.trustees[i].opening(sealed)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			root, err := freezeTerminal(header, bytes.NewReader(board))
			if err != nil {
				t.Fatal(err)
			}
			var wire bytes.Buffer
			if err := binary.Write(&wire, binary.BigEndian, header); err != nil {
				t.Fatal(err)
			}
			wire.Write(board)
			wire.Write(opens[0][:])
			wire.Write(opens[1][:])
			if got, err := verifyTerminal(&wire, root); err == nil || got != (verification{}) {
				t.Fatal("noncanonical authenticated row accepted", got)
			}
		})
	}
}

func TestPinnedRowsAndPrivateWorkCleanup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "board")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.Write([]byte("ab11cd22")); err != nil {
		t.Fatal(err)
	}
	pins, err := preflight(f, 2, 4, 2)
	if err != nil {
		t.Fatal(err)
	}
	row := make([]byte, 4)
	if err := readPinnedRow(f, row, 1, pins[1]); err != nil || string(row) != "cd22" {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("cd23"), 4); err != nil {
		t.Fatal(err)
	}
	if err := readPinnedRow(f, row, 1, pins[1]); err == nil {
		t.Fatal("same header, changed row passed the second read")
	}
	next := filepath.Join(dir, "incomplete")
	want := errors.New("synthetic work failure")
	if err := writeBoard(next, func(w io.Writer) error { _, _ = w.Write([]byte("partial")); return want }); !errors.Is(err, want) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(next); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial private board remains", err)
	}
	if err := publishNew(path, func(w io.Writer) error { _, err := w.Write([]byte("replacement")); return err }); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil || string(saved) != "ab11cd23" {
		t.Fatal("existing file changed", err)
	}
}
