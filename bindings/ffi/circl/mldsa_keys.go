// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// Key expansion/public derivation only; signing remains in the SDK's OQS layer.
func mldsaKey(parameter int, encoded []byte) (public, expanded []byte, err error) {
	var seed [32]byte
	defer clear(seed[:])
	if len(encoded) == 32 {
		copy(seed[:], encoded)
	}
	switch parameter {
	case 44:
		var sk *mldsa44.PrivateKey
		if len(encoded) == 32 {
			_, sk = mldsa44.NewKeyFromSeed(&seed)
		} else {
			sk = new(mldsa44.PrivateKey)
			err = sk.UnmarshalBinary(encoded)
		}
		if err != nil {
			return nil, nil, err
		}
		defer func() { *sk = mldsa44.PrivateKey{} }()
		public, err = sk.Public().(*mldsa44.PublicKey).MarshalBinary()
		if err == nil {
			expanded, err = sk.MarshalBinary()
		}
	case 65:
		var sk *mldsa65.PrivateKey
		if len(encoded) == 32 {
			_, sk = mldsa65.NewKeyFromSeed(&seed)
		} else {
			sk = new(mldsa65.PrivateKey)
			err = sk.UnmarshalBinary(encoded)
		}
		if err != nil {
			return nil, nil, err
		}
		defer func() { *sk = mldsa65.PrivateKey{} }()
		public, err = sk.Public().(*mldsa65.PublicKey).MarshalBinary()
		if err == nil {
			expanded, err = sk.MarshalBinary()
		}
	case 87:
		var sk *mldsa87.PrivateKey
		if len(encoded) == 32 {
			_, sk = mldsa87.NewKeyFromSeed(&seed)
		} else {
			sk = new(mldsa87.PrivateKey)
			err = sk.UnmarshalBinary(encoded)
		}
		if err != nil {
			return nil, nil, err
		}
		defer func() { *sk = mldsa87.PrivateKey{} }()
		public, err = sk.Public().(*mldsa87.PublicKey).MarshalBinary()
		if err == nil {
			expanded, err = sk.MarshalBinary()
		}
	default:
		err = errors.New("unsupported ML-DSA parameter")
	}
	return
}
