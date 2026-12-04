package main

import (
	"encoding/binary"
	"fmt"
	"io"
)

const payloadBytes = 30
const field = 257
const shareBytes = 2 * payloadBytes

// All 65,535 accepted 16-bit values give equal mass to the 257 residues.
func slope(coins io.Reader) (int, error) {
	var b [2]byte
	for {
		if _, err := io.ReadFull(coins, b[:]); err != nil {
			return 0, err
		}
		x := binary.LittleEndian.Uint16(b[:])
		if x != 65535 {
			return int(x) % field, nil
		}
	}
}

func share(m [payloadBytes]byte, coins io.Reader) ([3][shareBytes]byte, error) {
	var result [3][shareBytes]byte
	for j, v := range m {
		a, err := slope(coins)
		if err != nil {
			return result, err
		}
		for i := range result {
			y := (int(v) + (i+1)*a) % field
			binary.LittleEndian.PutUint16(result[i][2*j:], uint16(y))
		}
	}
	return result, nil
}

func mod(x int) int { return (x%field + field) % field }
func recover(i, j int, first, second []byte) ([payloadBytes]byte, error) {
	var m [payloadBytes]byte
	if len(first) != shareBytes || len(second) != shareBytes || i < 1 || j > 3 || i >= j {
		return m, fmt.Errorf("bad shares")
	}
	inverse := 1
	if j-i == 2 {
		inverse = 129
	}
	for c := range m {
		y := int(binary.LittleEndian.Uint16(first[2*c:]))
		z := int(binary.LittleEndian.Uint16(second[2*c:]))
		if y >= field || z >= field {
			return m, fmt.Errorf("noncanonical share")
		}
		v := mod((j*y - i*z) * inverse)
		if v >= 256 {
			return m, fmt.Errorf("recovered non-byte")
		}
		m[c] = byte(v)
	}
	return m, nil
}

func shuffleMap(n int, coins io.Reader) ([]uint32, error) {
	p := make([]uint32, n)
	for i := range p {
		p[i] = uint32(i)
	}
	var b [4]byte
	for i := n - 1; i > 0; i-- {
		size := uint64(i + 1)
		limit := (uint64(1) << 32) / size * size
		for {
			if _, err := io.ReadFull(coins, b[:]); err != nil {
				return nil, err
			}
			x := uint64(binary.LittleEndian.Uint32(b[:]))
			if x < limit {
				j := int(x % size)
				p[i], p[j] = p[j], p[i]
				break
			}
		}
	}
	return p, nil
}

func makeLabel(choice int) [payloadBytes]byte {
	var m [payloadBytes]byte
	m[0] = byte(choice + 1)
	return m
}
