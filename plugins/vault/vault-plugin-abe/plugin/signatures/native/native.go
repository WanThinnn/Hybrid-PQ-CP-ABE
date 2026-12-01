// SPDX-License-Identifier: Apache-2.0
// Package native owns the 6.2 C ABI boundary. No handles cross HTTP or storage.
package native

/*
#cgo CFLAGS: -I${SRCDIR}/../../../../../../include
#cgo linux LDFLAGS: -L${SRCDIR}/../../../../../../lib -l:libhybrid-pq-cp-abe.so -Wl,-rpath,${SRCDIR}/../../../../../../lib -Wl,-rpath,$ORIGIN
#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"
#include <stdlib.h>
static void wipe62(void *v, size_t n) { volatile unsigned char *p=v; while(p && n--) *p++=0; }
*/
import "C"

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unsafe"
)

const MaxBytes = 16 << 20

func ValidAlgorithm(a int) bool {
	return a == 0 || a == 1 || a == 2 || a == 3 || a == 44 || a == 65 || a == 87
}
func status(code C.int) error {
	if code == C.HCPABE_SUCCESS {
		return nil
	}
	return fmt.Errorf("native: %s (%d)", C.GoString(C.getErrorMessage(code)), int(code))
}

type buffer struct {
	p *C.uchar
	n C.size_t
}

func (b *buffer) close() {
	if b.p != nil {
		C.wipe62(unsafe.Pointer(b.p), b.n)
		C.freeBuffer(b.p)
		b.p = nil
	}
}
func (b buffer) bytes() []byte { return C.GoBytes(unsafe.Pointer(b.p), C.int(b.n)) }
func (b buffer) encoded() string {
	v := b.bytes()
	defer clear(v)
	return base64.StdEncoding.EncodeToString(v)
}

// Identity returns expanded SDK secret bytes and raw public bytes.
func Identity(a int) (secret, public []byte, err error) {
	if !ValidAlgorithm(a) {
		return nil, nil, fmt.Errorf("invalid signing algorithm")
	}
	var key *C.HCPABESignatureKey
	var pk, sk buffer
	defer pk.close()
	defer sk.close()
	defer func() { C.digital_signature_key_free(key) }()
	if err = status(C.digital_signature_generate_keypair(C.int(a), &pk.p, &pk.n, &key)); err != nil {
		return
	}
	if err = status(C.digital_signature_export_key(key, &sk.p, &sk.n)); err != nil {
		return
	}
	return sk.bytes(), pk.bytes(), nil
}

// Request uses Base64 binary fields and plain text policy/names. Caller authorizes
// the operation and supplies its agency identity from protected storage.
type Request struct {
	Text                                 map[string]string
	Algorithm, Scheme, AES, OldAlgorithm int
	Index, Time, NotBefore, NotAfter     uint64
	Current, CA                          bool
	Chain                                []string
	Secret, LegacyPublic, LegacySecret   []byte
	LegacyParameter                      int
}

func Run(op string, r Request) (result map[string]interface{}, err error) {
	var inputs []buffer
	var stringsToFree []*C.char
	defer func() {
		for i := range inputs {
			inputs[i].close()
		}
		for _, p := range stringsToFree {
			C.free(unsafe.Pointer(p))
		}
	}()
	var inputErr error
	total := 0
	get := func(name string) buffer {
		text := r.Text[name]
		if len(text) > ((MaxBytes+2)/3)*4 {
			inputErr = fmt.Errorf("%s exceeds binary budget", name)
			return buffer{}
		}
		v, e := base64.StdEncoding.Strict().DecodeString(text)
		if e != nil {
			inputErr = fmt.Errorf("%s must be Base64", name)
			return buffer{}
		}
		defer clear(v)
		total += len(v)
		if total > MaxBytes {
			inputErr = fmt.Errorf("request exceeds total binary budget")
			return buffer{}
		}
		b := buffer{n: C.size_t(len(v))}
		if len(v) > 0 {
			b.p = (*C.uchar)(C.CBytes(v))
		}
		inputs = append(inputs, b)
		return b
	}
	txt := func(name string) *C.char {
		s := r.Text[name]
		if strings.ContainsRune(s, 0) {
			inputErr = fmt.Errorf("%s contains NUL", name)
		}
		p := C.CString(s)
		stringsToFree = append(stringsToFree, p)
		return p
	}
	// Decode only fields declared by the backend. Empty optional context is valid.
	fields := map[string]buffer{}
	for _, name := range []string{"document", "ciphertext", "envelope", "metadata", "message", "signature", "public_key", "certificate", "expected_certificate", "issuer_certificate", "anchor", "csr", "secret_key", "abe_public_key", "old_public_key", "old_signature", "old_context", "old_verify_key"} {
		fields[name] = get(name)
	}
	if inputErr != nil {
		return nil, inputErr
	}
	var chainPtr **C.uchar
	var chainLen *C.size_t
	if len(r.Chain) > 16 {
		return nil, fmt.Errorf("chain exceeds 16 certificates")
	}
	if len(r.Chain) > 0 {
		chainPtr = (**C.uchar)(C.calloc(C.size_t(len(r.Chain)), C.size_t(unsafe.Sizeof(uintptr(0)))))
		chainLen = (*C.size_t)(C.calloc(C.size_t(len(r.Chain)), C.size_t(unsafe.Sizeof(C.size_t(0)))))
		defer C.free(unsafe.Pointer(chainPtr))
		defer C.free(unsafe.Pointer(chainLen))
		if chainPtr == nil || chainLen == nil {
			return nil, fmt.Errorf("chain allocation failed")
		}
		ps := unsafe.Slice(chainPtr, len(r.Chain))
		ns := unsafe.Slice(chainLen, len(r.Chain))
		for i, s := range r.Chain {
			r.Text["chain_item"] = s
			b := get("chain_item")
			ps[i] = b.p
			ns[i] = b.n
		}
		if inputErr != nil {
			return nil, inputErr
		}
	}
	var key *C.HCPABESignatureKey
	defer func() { C.digital_signature_key_free(key) }()
	needsKey := op == "sign" || op == "sign_ciphertext" || op == "sign_document" || op == "encrypt_and_sign_document" || op == "countersign_document" || op == "update_signature_document_from_detached" || op == "update_signature_document_from_ciphertext" || op == "issue_certificate"
	if needsKey {
		if len(r.Secret) > 0 {
			p := C.CBytes(r.Secret)
			defer C.free(p)
			defer C.wipe62(p, C.size_t(len(r.Secret)))
			err = status(C.digital_signature_import_key((*C.uchar)(p), C.size_t(len(r.Secret)), &key))
		} else if len(r.LegacyPublic) > 0 && len(r.LegacySecret) > 0 {
			pk, e := base64.StdEncoding.Strict().DecodeString(string(r.LegacyPublic))
			if e != nil {
				return nil, fmt.Errorf("invalid legacy public key")
			}
			sk, e := base64.StdEncoding.Strict().DecodeString(string(r.LegacySecret))
			if e != nil {
				return nil, fmt.Errorf("invalid legacy secret key")
			}
			defer clear(sk)
			p, q := C.CBytes(pk), C.CBytes(sk)
			defer C.free(p)
			defer C.free(q)
			defer C.wipe62(q, C.size_t(len(sk)))
			a := r.LegacyParameter
			if a == 0 {
				a = 87
			}
			err = status(C.digital_signature_import_ml_dsa(C.int(a), (*C.uchar)(p), C.size_t(len(pk)), (*C.uchar)(q), C.size_t(len(sk)), &key))
		} else {
			return nil, fmt.Errorf("agency signing identity unavailable")
		}
		if err != nil {
			return nil, err
		}
	}
	var out buffer
	defer out.close()
	d, c, e, m, msg, sig, pk, cert, expected, issuer, anchor, csr, sk, apk, oldpk, oldsig, oldctx, oldverify := fields["document"], fields["ciphertext"], fields["envelope"], fields["metadata"], fields["message"], fields["signature"], fields["public_key"], fields["certificate"], fields["expected_certificate"], fields["issuer_certificate"], fields["anchor"], fields["csr"], fields["secret_key"], fields["abe_public_key"], fields["old_public_key"], fields["old_signature"], fields["old_context"], fields["old_verify_key"]
	var code C.int
	var algorithm C.int
	output := ""
	format := C.HCPABEDocumentFormat(C.HCPABE_DOCUMENT_PDF)
	current, ca := C.int(0), C.int(0)
	if r.Current {
		current = 1
	}
	if r.CA {
		ca = 1
	}
	switch op {
	case "sign":
		output = "signature"
		code = C.digital_signature_sign(key, msg.p, msg.n, nil, 0, &out.p, &out.n)
	case "verify":
		code = C.digital_signature_verify(C.int(r.Algorithm), msg.p, msg.n, nil, 0, sig.p, sig.n, pk.p, pk.n)
	case "sign_ciphertext":
		output = "envelope"
		code = C.hybrid_cpabe_signBuffer_ciphertext(key, c.p, c.n, m.p, m.n, &out.p, &out.n)
	case "verify_ciphertext":
		output = "ciphertext"
		code = C.hybrid_cpabe_verifyBuffer_ciphertext(C.int(r.Algorithm), pk.p, pk.n, e.p, e.n, m.p, m.n, &out.p, &out.n)
	case "sign_document":
		output = "document"
		code = C.document_signature_sign(format, key, cert.p, cert.n, chainPtr, chainLen, C.size_t(len(r.Chain)), d.p, d.n, &out.p, &out.n)
	case "verify_document":
		code = C.document_signature_verify(format, d.p, d.n, C.size_t(r.Index), expected.p, expected.n, C.uint64_t(r.Time), current, &algorithm)
	case "document_certificate":
		output = "certificate"
		code = C.document_signature_certificate(format, d.p, d.n, C.size_t(r.Index), &out.p, &out.n)
	case "encrypt_and_sign_document":
		output = "ciphertext"
		policy := txt("policy")
		if inputErr != nil {
			return nil, inputErr
		}
		code = C.hybrid_cpabe_encryptBuffer_and_sign_document_with_params(format, key, cert.p, cert.n, chainPtr, chainLen, C.size_t(len(r.Chain)), apk.p, apk.n, C.CPABEScheme(r.Scheme), C.int(r.AES), d.p, d.n, policy, &out.p, &out.n)
	case "decrypt_and_verify_document":
		output = "document"
		code = C.hybrid_cpabe_decryptBuffer_and_verify_document(format, sk.p, sk.n, c.p, c.n, expected.p, expected.n, C.size_t(r.Index), C.uint64_t(r.Time), current, &out.p, &out.n)
	case "countersign_document":
		output = "ciphertext"
		policy := txt("policy")
		if inputErr != nil {
			return nil, inputErr
		}
		code = C.hybrid_cpabe_countersignBuffer_document_with_params(format, key, cert.p, cert.n, chainPtr, chainLen, C.size_t(len(r.Chain)), sk.p, sk.n, c.p, c.n, expected.p, expected.n, C.uint64_t(r.Time), apk.p, apk.n, C.CPABEScheme(r.Scheme), C.int(r.AES), policy, &out.p, &out.n)
	case "update_signature_document_from_detached":
		output = "document"
		code = C.hybrid_cpabe_updateBuffer_signature_document_from_detached(format, key, cert.p, cert.n, d.p, d.n, C.int(r.OldAlgorithm), oldpk.p, oldpk.n, oldsig.p, oldsig.n, oldctx.p, oldctx.n, &out.p, &out.n)
	case "update_signature_document_from_ciphertext":
		output = "document"
		code = C.hybrid_cpabe_updateBuffer_signature_document_from_ciphertext(format, key, cert.p, cert.n, sk.p, sk.n, oldverify.p, oldverify.n, c.p, c.n, &out.p, &out.n)
	case "verify_csr":
		code = C.signature_csr_verify(csr.p, csr.n, C.int(r.Algorithm), pk.p, pk.n)
	case "issue_certificate":
		// Require a verified CSR and bind its proof to the exact subject public key.
		code = C.signature_csr_verify(csr.p, csr.n, C.int(r.Algorithm), pk.p, pk.n)
		if code != 0 {
			return nil, status(code)
		}
		subject := txt("subject_name")
		if inputErr != nil {
			return nil, inputErr
		}
		output = "certificate"
		code = C.signature_certificate_issue(key, C.int(r.Algorithm), pk.p, pk.n, subject, C.uint64_t(r.NotBefore), C.uint64_t(r.NotAfter), ca, issuer.p, issuer.n, &out.p, &out.n)
	case "verify_certificate_chain":
		code = C.signature_certificate_verify_chain(cert.p, cert.n, chainPtr, chainLen, C.size_t(len(r.Chain)), anchor.p, anchor.n, C.uint64_t(r.Time))
	default:
		return nil, fmt.Errorf("unsupported operation")
	}
	if err = status(code); err != nil {
		return nil, err
	}
	result = map[string]interface{}{"verified": true}
	if output != "" {
		result = map[string]interface{}{output: out.encoded()}
	}
	if op == "verify_document" {
		result["algorithm"] = int(algorithm)
	}
	return result, nil
}
