package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"os"
)

type trial struct {
	scheme           string
	session          [32]byte
	mixers, trustees [3]layer
	coins            io.Reader
}

func newTrial(name string) (*trial, error) {
	s, err := suiteByName(name)
	if err != nil {
		return nil, err
	}
	t := &trial{scheme: name, coins: bufio.NewReaderSize(rand.Reader, 65536)}
	if _, err := rand.Read(t.session[:]); err != nil {
		return nil, err
	}
	for _, role := range []string{"mixer", "trustee"} {
		for i := 0; i < 3; i++ {
			var k recipient
			var err error
			if name == "mlkem1024" {
				k, err = newMLKEM()
			} else {
				k, err = newOptional(name)
			}
			if err != nil {
				t.close()
				return nil, err
			}
			if k.size != s.ciphertextBytes {
				if k.close != nil {
					k.close()
				}
				t.close()
				return nil, fmt.Errorf("KEM ciphertext size disagrees with terminal suite")
			}
			l := layer{recipient: k, domain: roleDomain(name, role, i), salt: t.session[:]}
			if role == "mixer" {
				t.mixers[i] = l
			} else {
				t.trustees[i] = l
			}
		}
	}
	return t, nil
}
func (t *trial) close() {
	for _, group := range []*[3]layer{&t.mixers, &t.trustees} {
		for i := range group {
			if group[i].close != nil {
				group[i].close()
				group[i].close = nil
			}
		}
	}
}

// Scan each privately created mixer input in full before drawing its permutation.
// Equal KEM headers always abort. Pin each complete row by position for the
// second pass. A hash collision between different KEM headers can abort a stage.
func preflight(src *os.File, n, width, kemSize int) ([][48]byte, error) {
	if n < 1 || n > maxBallots || width < kemSize || kemSize <= 0 {
		return nil, fmt.Errorf("invalid stage dimensions")
	}
	r := bufio.NewReaderSize(io.NewSectionReader(src, 0, int64(n)*int64(width)+1), 128*1024)
	seen := make(map[[48]byte]struct{}, n)
	pins := make([][48]byte, n)
	row := make([]byte, width)
	duplicate := false
	for i := range pins {
		if _, err := io.ReadFull(r, row); err != nil {
			return nil, fmt.Errorf("invalid stage board size")
		}
		digest := sha512.Sum384(row[:kemSize])
		if _, ok := seen[digest]; ok {
			duplicate = true
		}
		seen[digest] = struct{}{}
		pins[i] = sha512.Sum384(row)
	}
	if err := requireEOF(r); err != nil {
		return nil, fmt.Errorf("invalid stage board size")
	}
	if duplicate {
		return nil, fmt.Errorf("duplicate KEM header in stage board")
	}
	return pins, nil
}
func readPinnedRow(src *os.File, row []byte, index uint32, pin [48]byte) error {
	if _, err := src.ReadAt(row, int64(index)*int64(len(row))); err != nil {
		return err
	}
	if sha512.Sum384(row) != pin {
		return fmt.Errorf("stage board rejected")
	}
	return nil
}
func (t *trial) cast(n int, out io.Writer) error {
	w := bufio.NewWriterSize(out, 128*1024)
	for i := 0; i < n; i++ {
		ss, err := share(makeLabel(i%3), t.coins)
		if err != nil {
			return err
		}
		row := make([]byte, 0, 3*(t.trustees[0].overhead()+shareBytes))
		for j := range ss {
			sealed, err := t.trustees[j].seal(ss[j][:])
			if err != nil {
				return err
			}
			row = append(row, sealed...)
		}
		for j := len(t.mixers) - 1; j >= 0; j-- {
			row, err = t.mixers[j].seal(row)
			if err != nil {
				return err
			}
		}
		if _, err = w.Write(row); err != nil {
			return err
		}
	}
	return w.Flush()
}

func (t *trial) mix(n, stage, width int, src *os.File, out io.Writer) error {
	pins, err := preflight(src, n, width, t.mixers[stage].size)
	if err != nil {
		return err
	}
	p, err := shuffleMap(n, t.coins)
	if err != nil {
		return err
	}
	buf := make([]byte, width)
	w := bufio.NewWriterSize(out, 128*1024)
	for _, i := range p {
		if err = readPinnedRow(src, buf, i, pins[i]); err != nil {
			return err
		}
		inner, err := t.mixers[stage].open(buf)
		if err != nil {
			return fmt.Errorf("stage board rejected")
		}
		if _, err = w.Write(inner); err != nil {
			return err
		}
	}
	return w.Flush()
}

func writeBoard(name string, fn func(io.Writer) error) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	workErr := fn(f)
	closeErr := f.Close()
	if workErr != nil || closeErr != nil {
		cleanupErr := os.Remove(name)
		return errors.Join(workErr, closeErr, cleanupErr)
	}
	return nil
}
