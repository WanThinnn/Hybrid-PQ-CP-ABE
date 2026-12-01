// SPDX-License-Identifier: Apache-2.0
package native

/*
#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"
#include <stdlib.h>
*/
import "C"
import (
	"fmt"
	"strings"
	"unsafe"
)

// Provision explicitly exports a fresh user signing secret. It never reuses
// the agency identity; applications requiring client-local signing use genkey.
func Provision(master []byte, attributes string, scheme, algorithm int) (map[string]interface{}, error) {
	if !ValidAlgorithm(algorithm) || len(master) == 0 || strings.TrimSpace(attributes) == "" || strings.ContainsRune(attributes, 0) {
		return nil, fmt.Errorf("invalid provisioning input")
	}
	p := C.CBytes(master)
	defer func() { clear(unsafe.Slice((*byte)(p), len(master))); C.free(p) }()
	a := C.CString(attributes)
	defer C.free(unsafe.Pointer(a))
	var user, pk, secret buffer
	var key *C.HCPABESignatureKey
	defer user.close()
	defer pk.close()
	defer secret.close()
	defer func() { C.digital_signature_key_free(key) }()
	if err := status(C.hybrid_cpabe_genkeyBuffer_with_signing((*C.uchar)(p), C.size_t(len(master)), a, &user.p, &user.n, &pk.p, &pk.n, &key, C.CPABEScheme(scheme), C.int(algorithm))); err != nil {
		return nil, err
	}
	if err := status(C.digital_signature_export_key(key, &secret.p, &secret.n)); err != nil {
		return nil, err
	}
	return map[string]interface{}{"secret_key": user.encoded(), "signing_public_key": pk.encoded(), "signing_private_key": secret.encoded(), "signing_algorithm": algorithm, "signing_key_format": "HCPASK01", "attributes": attributes}, nil
}
