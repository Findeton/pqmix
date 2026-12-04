// The synthetic producer and key-independent terminal verifier share the decoder.
// Demo fixes the board internally, then prints its root after releasing the two
// selected openings. An auditor must obtain a root fixed by a trusted board
// authority before any opening; replaying the demo root checks self-consistency.
// Only the three mixer input lists undergo the duplicate KEM-header precheck.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

type demoResult struct {
	verification
	Scheme                string     `json:"scheme"`
	InitialBytesPerBallot int        `json:"initial_bytes_per_ballot"`
	WorkingBoardPeakBytes int64      `json:"working_board_peak_bytes"`
	CastSeconds           float64    `json:"cast_s"`
	MixSeconds            [3]float64 `json:"mix_s"`
	OpeningSeconds        float64    `json:"opening_s"`
}

// Publish only a completely written archive and never replace an existing name.
// The temporary file and destination use the same filesystem for the hard link.
func publishNew(path string, write func(io.Writer) error) error {
	if path == "" {
		return write(io.Discard)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".pqmix-openings-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = write(f); err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	return os.Link(f.Name(), path)
}

func runDemo(n int, algorithm string, pair quorum, privateDir, output string) (demoResult, error) {
	var result demoResult
	if n < 1 || n > maxBallots || !pair.valid() {
		return result, fmt.Errorf("invalid ballot count or trustee quorum")
	}
	if output != "" {
		_, err := os.Lstat(output)
		if err == nil {
			return result, fmt.Errorf("output path already exists")
		}
		if !errors.Is(err, os.ErrNotExist) {
			return result, err
		}
	}
	t, err := newTrial(algorithm)
	if err != nil {
		return result, err
	}
	defer t.close()
	header, err := t.header(n, pair)
	if err != nil {
		return result, err
	}
	temp, err := os.MkdirTemp(privateDir, "pqmix-kem-")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(temp)

	width := 3*shareBytes + 6*t.mixers[0].overhead()
	result.Scheme = algorithm
	result.InitialBytesPerBallot = width
	result.WorkingBoardPeakBytes = int64(n) * int64(2*width-t.mixers[0].overhead())
	previous := filepath.Join(temp, "cast")
	begin := time.Now()
	if err = writeBoard(previous, func(w io.Writer) error { return t.cast(n, w) }); err != nil {
		return result, err
	}
	result.CastSeconds = time.Since(begin).Seconds()

	// Simulate an unavailable third trustee by removing its encapsulation and
	// decapsulation handles. This single-process demo provides no secure erasure.
	absent := 6 - int(pair[0]) - int(pair[1]) - 1
	t.trustees[absent].encap = nil
	t.trustees[absent].decap = nil
	for stage := range t.mixers {
		begin = time.Now()
		src, err := os.Open(previous)
		if err != nil {
			return result, err
		}
		next := filepath.Join(temp, fmt.Sprintf("stage-%d", stage))
		err = writeBoard(next, func(w io.Writer) error { return t.mix(n, stage, width, src, w) })
		cerr := src.Close()
		if err != nil {
			return result, err
		}
		if cerr != nil {
			return result, cerr
		}
		width -= t.mixers[stage].overhead()
		stat, err := os.Stat(next)
		if err != nil {
			return result, err
		}
		if stat.Size() != int64(width)*int64(n) {
			return result, fmt.Errorf("incorrect stage size")
		}
		if err = os.Remove(previous); err != nil {
			return result, err
		}
		previous = next
		result.MixSeconds[stage] = time.Since(begin).Seconds()
	}

	f, err := os.Open(previous)
	if err != nil {
		return result, err
	}
	defer f.Close()
	begin = time.Now()
	pin, err := freezeTerminal(header, f)
	if err != nil {
		return result, err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return result, err
	}
	var counts [3]int
	err = publishNew(output, func(w io.Writer) error {
		var e error
		counts, e = t.writeOpenings(header, pin, f, w)
		if e != nil {
			return e
		}
		for i, count := range counts {
			if count != (n+2-i)/3 {
				return fmt.Errorf("synthetic multiset mismatch")
			}
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	result.OpeningSeconds = time.Since(begin).Seconds()
	result.verification = resultFor(header, pin, counts)
	return result, nil
}

func cli(args []string, out, stderr io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: pqmix-kem demo [flags] | verify -in FILE -root HEX")
	}
	switch args[0] {
	case "demo":
		fs := flag.NewFlagSet("demo", flag.ContinueOnError)
		fs.SetOutput(stderr)
		n := fs.Int("n", 8, "number of synthetic ballots (1..100000)")
		kem := fs.String("kem", "mlkem1024", "mlkem1024, frodo1344 or hqc5")
		quorumID := fs.String("quorum", "12", "two available trustees: 12, 13 or 23")
		dir := fs.String("tmp", "", "parent for temporary private boards")
		path := fs.String("out", "", "new public terminal archive (optional)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("unexpected demo arguments")
		}
		pair, err := parseQuorum(*quorumID)
		if err != nil {
			return err
		}
		result, err := runDemo(*n, *kem, pair, *dir, *path)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ContinueOnError)
		fs.SetOutput(stderr)
		path := fs.String("in", "", "public terminal archive")
		root := fs.String("root", "", "96 hex digits from an authority that pinned the ciphertext board before release; the demo prints its own root afterward")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *path == "" || len(*root) != 96 {
			return fmt.Errorf("verify requires -in FILE and -root <96 hex digits>")
		}
		var pin [48]byte
		if _, err := hex.Decode(pin[:], []byte(*root)); err != nil {
			return fmt.Errorf("invalid terminal root: %w", err)
		}
		file, err := os.Open(*path)
		if err != nil {
			return err
		}
		defer file.Close()
		result, err := verifyTerminal(file, pin)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	default:
		return fmt.Errorf("unknown command %q; use demo or verify", args[0])
	}
}

func main() {
	if err := cli(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
