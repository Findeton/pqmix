package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
)

const bindingBytes = 48

// One recipient may release this opening for a share on the final board.
// Opening material for a mixer layer remains a private proof witness.
type envelopeOpening [64]byte

// An independent verifier needs only this public context and the final envelope.
type publicEnvelopeContext struct {
	kemSize int
	keyID   [48]byte
	domain  string
	session []byte
}

func (l layer) publicContext() publicEnvelopeContext {
	return publicEnvelopeContext{l.size, l.publicDigest, l.domain, l.salt}
}

func (p publicEnvelopeContext) digest(ct []byte) [48]byte {
	h := sha512.New384()
	h.Write([]byte("pqmix/committed-envelope/v1/context"))
	for _, b := range [][]byte{p.session, []byte(p.domain), p.keyID[:], ct} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	var context [48]byte
	copy(context[:], h.Sum(nil))
	return context
}

func deriveOpening(secret []byte, session []byte, context [48]byte) (envelopeOpening, error) {
	var opening envelopeOpening
	info := "pqmix/committed-envelope/v1/derive/" + string(context[:])
	both, err := hkdf.Key(sha512.New384, secret, session, info, len(opening))
	if err != nil {
		return opening, err
	}
	copy(opening[:], both)
	return opening, nil
}

func openingCommitment(context [48]byte, opening envelopeOpening) [48]byte {
	h := sha512.New384()
	h.Write([]byte("pqmix/committed-envelope/v1/commit"))
	h.Write(context[:])
	h.Write(opening[:])
	var commitment [48]byte
	copy(commitment[:], h.Sum(nil))
	return commitment
}

func openingAEAD(opening envelopeOpening) (cipher.AEAD, error) {
	block, err := aes.NewCipher(opening[:32])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (l layer) seal(message []byte) ([]byte, error) {
	secret, ct, err := l.encap()
	if err != nil {
		return nil, err
	}
	context := l.publicContext().digest(ct)
	opening, err := deriveOpening(secret, l.salt, context)
	if err != nil {
		return nil, err
	}
	commitment := openingCommitment(context, opening)
	a, err := openingAEAD(opening)
	if err != nil {
		return nil, err
	}
	row := make([]byte, 0, len(ct)+bindingBytes+a.Overhead()+len(message))
	row = append(row, ct...)
	row = append(row, commitment[:]...)
	return a.Seal(row, nil, message, context[:]), nil
}

func (l layer) opening(row []byte) (envelopeOpening, error) {
	var zero envelopeOpening
	if len(row) < l.size+bindingBytes+28 {
		return zero, fmt.Errorf("short committed envelope")
	}
	ct := row[:l.size]
	secret, err := l.decap(ct)
	if err != nil {
		return zero, err
	}
	return deriveOpening(secret, l.salt, l.publicContext().digest(ct))
}

func (p publicEnvelopeContext) verifyOpening(row []byte, opening envelopeOpening) ([]byte, error) {
	end := p.kemSize + bindingBytes
	if len(row) < end+28 {
		return nil, fmt.Errorf("short committed envelope")
	}
	context := p.digest(row[:p.kemSize])
	commitment := openingCommitment(context, opening)
	if subtle.ConstantTimeCompare(commitment[:], row[p.kemSize:end]) != 1 {
		return nil, fmt.Errorf("opening disagrees with published commitment")
	}
	a, err := openingAEAD(opening)
	if err != nil {
		return nil, err
	}
	return a.Open(nil, nil, row[end:], context[:])
}

type recipient struct {
	size         int
	encap        func() ([]byte, []byte, error)
	decap        func([]byte) ([]byte, error)
	publicDigest [48]byte
	close        func()
}
type layer struct {
	recipient
	domain string
	salt   []byte
}

func (l layer) open(row []byte) ([]byte, error) {
	opening, err := l.opening(row)
	if err != nil {
		return nil, err
	}
	return l.publicContext().verifyOpening(row, opening)
}
func (l layer) overhead() int { return l.size + bindingBytes + 28 }
func roleDomain(algorithm, role string, index int) string {
	return fmt.Sprintf("pqmix-research-envelope-v1/%s/%s/%d", algorithm, role, index)
}
func newMLKEM() (recipient, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return recipient{}, err
	}
	ek := dk.EncapsulationKey()
	encap := func() ([]byte, []byte, error) { ss, ct := ek.Encapsulate(); return ss, ct, nil }
	return recipient{size: mlkem.CiphertextSize1024, encap: encap, decap: dk.Decapsulate, publicDigest: sha512.Sum384(ek.Bytes())}, nil
}
