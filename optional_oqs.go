//go:build oqs

package main

/*
#cgo pkg-config: liboqs
#include <oqs/oqs.h>
#include <stdlib.h>
*/
import "C"

import (
	"crypto/sha512"
	"fmt"
	"unsafe"
)

// Fixed-size buffers have no Go pointers. The native calls are synchronous.
func ptr(b []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.Pointer(&b[0])) }

func newOptional(name string) (recipient, error) {
	label, ok := map[string]string{"frodo1344": "FrodoKEM-1344-SHAKE", "hqc5": "HQC-5"}[name]
	if !ok {
		return recipient{}, fmt.Errorf("unknown KEM %s", name)
	}
	alg := C.CString(label)
	defer C.free(unsafe.Pointer(alg))
	kem := C.OQS_KEM_new(alg)
	if kem == nil {
		return recipient{}, fmt.Errorf("KEM disabled: %s", label)
	}
	expected := map[string]int{"frodo1344": 21696, "hqc5": 14421}[name]
	if int(kem.length_ciphertext) != expected || int(kem.length_shared_secret) != 32 {
		C.OQS_KEM_free(kem)
		return recipient{}, fmt.Errorf("unexpected variant or size of %s", label)
	}
	pk := make([]byte, int(kem.length_public_key))
	sk := make([]byte, int(kem.length_secret_key))
	if C.OQS_KEM_keypair(kem, ptr(pk), ptr(sk)) != C.OQS_SUCCESS {
		C.OQS_KEM_free(kem)
		return recipient{}, fmt.Errorf("keypair failed")
	}
	encap := func() ([]byte, []byte, error) {
		ct := make([]byte, expected)
		ss := make([]byte, 32)
		if C.OQS_KEM_encaps(kem, ptr(ct), ptr(ss), ptr(pk)) != C.OQS_SUCCESS {
			return nil, nil, fmt.Errorf("encaps failed")
		}
		return ss, ct, nil
	}
	decap := func(ct []byte) ([]byte, error) {
		if len(ct) != expected {
			return nil, fmt.Errorf("incorrect KEM length")
		}
		ss := make([]byte, 32)
		if C.OQS_KEM_decaps(kem, ptr(ss), ptr(ct), ptr(sk)) != C.OQS_SUCCESS {
			return nil, fmt.Errorf("decaps failed")
		}
		return ss, nil
	}
	return recipient{size: expected, encap: encap, decap: decap, publicDigest: sha512.Sum384(pk), close: func() { C.OQS_KEM_free(kem) }}, nil
}
