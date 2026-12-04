// The terminal archive carries public final envelopes and exactly two openings per
// row. A separately authenticated terminal root pins its context and ordered rows.
// Cast and shuffle evidence is outside this file's verification scope.
package main

import (
	"bufio"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
)

const maxBallots = 100_000
const terminalDomain = "pqmix/terminal-board/v1"

var terminalMagic = [8]byte{'P', 'Q', 'M', 'X', 'K', 'E', 'M', 1}

type suite struct {
	id              byte
	name            string
	ciphertextBytes int
}

var supportedSuites = [...]suite{
	{1, "mlkem1024", 1568},
	{2, "frodo1344", 21696},
	{3, "hqc5", 14421},
}

func suiteByName(name string) (suite, error) {
	for _, s := range supportedSuites {
		if s.name == name {
			return s, nil
		}
	}
	return suite{}, fmt.Errorf("unknown KEM %q", name)
}

type quorum [2]byte

func (p quorum) valid() bool {
	return p[0] >= 1 && p[0] < p[1] && p[1] <= 3
}
func (p quorum) String() string { return fmt.Sprintf("%d%d", p[0], p[1]) }

func parseQuorum(s string) (quorum, error) {
	if len(s) == 2 {
		p := quorum{s[0] - '0', s[1] - '0'}
		if p.valid() {
			return p, nil
		}
	}
	return quorum{}, fmt.Errorf("choose trustee quorum 12, 13 or 23")
}

// binary.BigEndian serializes these fields in order with no alignment padding.
// KeyIDs contains mixer 0..2 followed by trustee 0..2.
type terminalHeader struct {
	Magic   [8]byte
	Suite   byte
	Count   uint32
	Pair    quorum
	Session [32]byte
	KeyIDs  [6][48]byte
}

func (t *trial) header(n int, pair quorum) (terminalHeader, error) {
	scheme, err := suiteByName(t.scheme)
	if err != nil {
		return terminalHeader{}, err
	}
	header := terminalHeader{Magic: terminalMagic, Suite: scheme.id, Count: uint32(n), Pair: pair, Session: t.session}
	for i := range t.mixers {
		header.KeyIDs[i] = t.mixers[i].publicDigest
		header.KeyIDs[3+i] = t.trustees[i].publicDigest
	}
	_, err = header.validate()
	return header, err
}

func (m terminalHeader) validate() (suite, error) {
	if m.Magic != terminalMagic {
		return suite{}, fmt.Errorf("unknown terminal archive version")
	}
	if m.Count < 1 || m.Count > maxBallots || !m.Pair.valid() {
		return suite{}, fmt.Errorf("invalid terminal count or quorum")
	}
	// Each role in the synthetic profile has an independent recipient key.
	for i := range m.KeyIDs {
		for j := 0; j < i; j++ {
			if m.KeyIDs[i] == m.KeyIDs[j] {
				return suite{}, fmt.Errorf("duplicate recipient key identifier")
			}
		}
	}
	for _, s := range supportedSuites {
		if s.id == m.Suite {
			return s, nil
		}
	}
	return suite{}, fmt.Errorf("unknown terminal KEM identifier")
}

func requireEOF(r io.Reader) error {
	var extra [1]byte
	_, err := io.ReadFull(r, extra[:])
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("unexpected trailing bytes")
}

func boardDigest(m terminalHeader) (hash.Hash, error) {
	h := sha512.New384()
	h.Write([]byte(terminalDomain))
	if err := binary.Write(h, binary.BigEndian, m); err != nil {
		return nil, err
	}
	return h, nil
}

func fixedDigest(h hash.Hash) [48]byte {
	var result [48]byte
	copy(result[:], h.Sum(nil))
	return result
}

func finalRowWidth(s suite) int {
	return 3 * (s.ciphertextBytes + bindingBytes + 28 + shareBytes)
}

// Compute the pin before the synthetic trustees disclose any opening.
func freezeTerminal(m terminalHeader, board io.Reader) ([48]byte, error) {
	var zero [48]byte
	s, err := m.validate()
	if err != nil {
		return zero, err
	}
	h, err := boardDigest(m)
	if err != nil {
		return zero, err
	}
	if _, err = io.CopyN(h, board, int64(m.Count)*int64(finalRowWidth(s))); err != nil {
		return zero, err
	}
	if err = requireEOF(board); err != nil {
		return zero, err
	}
	return fixedDigest(h), nil
}

type terminalChecker struct {
	header     terminalHeader
	shareWidth int
	contexts   [2]publicEnvelopeContext
	hash       hash.Hash
	counts     [3]int
}

func newTerminalChecker(m terminalHeader) (*terminalChecker, error) {
	s, err := m.validate()
	if err != nil {
		return nil, err
	}
	h, err := boardDigest(m)
	if err != nil {
		return nil, err
	}
	t := &terminalChecker{header: m, shareWidth: finalRowWidth(s) / 3, hash: h}
	for k, id := range m.Pair {
		i := int(id) - 1
		t.contexts[k] = publicEnvelopeContext{
			kemSize: s.ciphertextBytes, keyID: m.KeyIDs[3+i],
			domain: roleDomain(s.name, "trustee", i), session: m.Session[:],
		}
	}
	return t, nil
}

func (t *terminalChecker) checkRow(row []byte, openings [2]envelopeOpening) error {
	if len(row) != 3*t.shareWidth {
		return fmt.Errorf("incorrect terminal row width")
	}
	var shares [2][]byte
	for k, id := range t.header.Pair {
		i := int(id) - 1
		part := row[i*t.shareWidth : (i+1)*t.shareWidth]
		var err error
		shares[k], err = t.contexts[k].verifyOpening(part, openings[k])
		if err != nil {
			return err
		}
	}
	label, err := recover(int(t.header.Pair[0]), int(t.header.Pair[1]), shares[0], shares[1])
	if err != nil {
		return err
	}
	choice := int(label[0]) - 1
	if choice < 0 || choice >= len(t.counts) || label != makeLabel(choice) {
		return fmt.Errorf("noncanonical synthetic ballot")
	}
	t.counts[choice]++
	t.hash.Write(row)
	return nil
}

func (t *terminalChecker) finish(pin [48]byte) error {
	if fixedDigest(t.hash) != pin {
		return fmt.Errorf("terminal board root mismatch")
	}
	return nil
}

func (t *trial) writeOpenings(m terminalHeader, pin [48]byte, board io.Reader, out io.Writer) ([3]int, error) {
	var zero [3]int
	checker, err := newTerminalChecker(m)
	if err != nil {
		return zero, err
	}
	w := bufio.NewWriterSize(out, 128*1024)
	if err := binary.Write(w, binary.BigEndian, m); err != nil {
		return zero, err
	}
	r := bufio.NewReaderSize(board, 128*1024)
	row := make([]byte, 3*checker.shareWidth)
	var openings [2]envelopeOpening
	for i := uint32(0); i < m.Count; i++ {
		if _, err := io.ReadFull(r, row); err != nil {
			return zero, err
		}
		for k, id := range m.Pair {
			j := int(id) - 1
			start := j * checker.shareWidth
			openings[k], err = t.trustees[j].opening(row[start : start+checker.shareWidth])
			if err != nil {
				return zero, err
			}
		}
		if err := checker.checkRow(row, openings); err != nil {
			return zero, err
		}
		if _, err = w.Write(row); err != nil {
			return zero, err
		}
		for k := range openings {
			if _, err = w.Write(openings[k][:]); err != nil {
				return zero, err
			}
		}
	}
	if err := requireEOF(r); err != nil {
		return zero, err
	}
	if err := checker.finish(pin); err != nil {
		return zero, err
	}
	if err = w.Flush(); err != nil {
		return zero, err
	}
	return checker.counts, nil
}

type verification struct {
	TerminalRoot          string `json:"terminal_root"`
	Ballots               uint32 `json:"ballots"`
	Quorum                string `json:"quorum"`
	Counts                [3]int `json:"counts"`
	TerminalOpenings      string `json:"terminal_openings"`
	CastProofsVerified    bool   `json:"cast_proofs_verified"`
	ShuffleProofsVerified bool   `json:"shuffle_proofs_verified"`
}

func resultFor(header terminalHeader, pin [48]byte, counts [3]int) verification {
	return verification{TerminalRoot: fmt.Sprintf("%x", pin), Ballots: header.Count,
		Quorum: header.Pair.String(), Counts: counts, TerminalOpenings: "verified"}
}

func verifyTerminal(in io.Reader, pin [48]byte) (verification, error) {
	r := bufio.NewReaderSize(in, 128*1024)
	var m terminalHeader
	if err := binary.Read(r, binary.BigEndian, &m); err != nil {
		return verification{}, err
	}
	checker, err := newTerminalChecker(m)
	if err != nil {
		return verification{}, err
	}
	row := make([]byte, 3*checker.shareWidth)
	var openings [2]envelopeOpening
	for i := uint32(0); i < m.Count; i++ {
		if _, err := io.ReadFull(r, row); err != nil {
			return verification{}, err
		}
		for k := range openings {
			if _, err := io.ReadFull(r, openings[k][:]); err != nil {
				return verification{}, err
			}
		}
		if err := checker.checkRow(row, openings); err != nil {
			return verification{}, err
		}
	}
	if err := requireEOF(r); err != nil {
		return verification{}, err
	}
	if err := checker.finish(pin); err != nil {
		return verification{}, err
	}
	return resultFor(m, pin, checker.counts), nil
}
