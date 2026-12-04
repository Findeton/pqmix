//go:build !oqs

package main

import "fmt"

func newOptional(name string) (recipient, error) {
	return recipient{}, fmt.Errorf("KEM %s requires the optional liboqs build", name)
}
