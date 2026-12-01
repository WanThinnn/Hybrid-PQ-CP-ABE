// SPDX-License-Identifier: Apache-2.0
package main

/*
#include <stdint.h>
#include <stddef.h>
*/
import "C"
import "unsafe"

//export CIRCL_MLDSA_Key
func CIRCL_MLDSA_Key(parameter C.int, encoded *C.uint8_t, length C.size_t,
	public *C.uint8_t, publicLen C.size_t, expanded *C.uint8_t, expandedLen C.size_t) (status C.int) {
	status = -1
	defer func() {
		if recover() != nil {
			status = -1
		}
	}()
	if encoded == nil || public == nil || expanded == nil || length > 4896 {
		return -1
	}
	pk, sk, err := mldsaKey(int(parameter), unsafe.Slice((*byte)(unsafe.Pointer(encoded)), int(length)))
	defer clear(sk)
	if err != nil || len(pk) != int(publicLen) || len(sk) != int(expandedLen) {
		return -1
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(public)), int(publicLen)), pk)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(expanded)), int(expandedLen)), sk)
	return 0
}
