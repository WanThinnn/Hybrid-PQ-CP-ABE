package main

/*
#include <stdint.h>
#include <stddef.h>
*/
import "C"

import (
	"unsafe"

	"github.com/cloudflare/circl/sign/ed448"
)

// Reuse the existing CIRCL/Go runtime for the one traditional primitive absent
// from Crypto++. These internal functions only handle Composite representatives
// (at most 1024 bytes), use pure Ed448, and always use an empty Ed448 context.
// C owns all inputs/outputs. No Go allocation or pointer escapes the call.

//export CIRCL_Ed448_PublicKey
func CIRCL_Ed448_PublicKey(seed *C.uint8_t, publicKey *C.uint8_t) (status C.int) {
	status = -1
	defer func() {
		if recover() != nil {
			status = -1
		}
	}()
	if seed == nil || publicKey == nil {
		return -1
	}
	private := ed448.NewKeyFromSeed(unsafe.Slice((*byte)(unsafe.Pointer(seed)), ed448.SeedSize))
	defer clear(private)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(publicKey)), ed448.PublicKeySize), private[ed448.SeedSize:])
	return 0
}

//export CIRCL_Ed448_Sign
func CIRCL_Ed448_Sign(seed *C.uint8_t, message *C.uint8_t, length C.size_t, signature *C.uint8_t) (status C.int) {
	status = -1
	defer func() {
		if recover() != nil {
			status = -1
		}
	}()
	if seed == nil || signature == nil || length > 1024 || (message == nil && length != 0) {
		return -1
	}
	private := ed448.NewKeyFromSeed(unsafe.Slice((*byte)(unsafe.Pointer(seed)), ed448.SeedSize))
	defer clear(private)
	data := unsafe.Slice((*byte)(unsafe.Pointer(message)), int(length))
	result := ed448.Sign(private, data, "")
	copy(unsafe.Slice((*byte)(unsafe.Pointer(signature)), ed448.SignatureSize), result)
	return 0
}

//export CIRCL_Ed448_Verify
func CIRCL_Ed448_Verify(publicKey *C.uint8_t, message *C.uint8_t, length C.size_t, signature *C.uint8_t) (status C.int) {
	status = -1
	defer func() {
		if recover() != nil {
			status = -1
		}
	}()
	if publicKey == nil || signature == nil || length > 1024 || (message == nil && length != 0) {
		return -1
	}
	public := unsafe.Slice((*byte)(unsafe.Pointer(publicKey)), ed448.PublicKeySize)
	data := unsafe.Slice((*byte)(unsafe.Pointer(message)), int(length))
	sig := unsafe.Slice((*byte)(unsafe.Pointer(signature)), ed448.SignatureSize)
	if ed448.Verify(public, data, sig, "") {
		return 0
	}
	return -1
}
