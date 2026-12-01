// SPDX-License-Identifier: Apache-2.0
package authority

import (
	"encoding/base64"
	"fmt"
	"testing"
)

// Prepared for the next native build; these tests require the 6.2 shared library.
func TestV62AgencyEnvelopes(t *testing.T) {
	for _, algorithm := range []int{0, 1, 2, 3, 44, 65, 87} {
		t.Run(fmt.Sprint(algorithm), func(t *testing.T) {
			b, s := newTestBackend(t)
			agency := request(t, b, s, "setup", map[string]interface{}{"signing_algorithm": algorithm, "create_only": true}, false)
			cipher := base64.StdEncoding.EncodeToString([]byte("opaque ciphertext"))
			meta := base64.StdEncoding.EncodeToString([]byte("tenant=a;request=1"))
			signed := request(t, b, s, "sign_ciphertext", map[string]interface{}{"ciphertext": cipher, "metadata": meta}, false)
			verify := map[string]interface{}{"algorithm": algorithm, "public_key": agency["signing_public_key"], "envelope": signed["envelope"], "metadata": meta}
			out := request(t, b, s, "verify_ciphertext", verify, false)
			if out["ciphertext"] != cipher {
				t.Fatal("ciphertext changed")
			}
			verify["metadata"] = base64.StdEncoding.EncodeToString([]byte("tenant=b;request=1"))
			request(t, b, s, "verify_ciphertext", verify, true)
			recovered := readPublicAuthority(t, b, s, "auto")
			if recovered["signing_key_id"] != agency["signing_key_id"] {
				t.Fatal("agency identity changed")
			}
			user := request(t, b, s, "genkey_with_signing", map[string]interface{}{"scheme": "ac17", "attributes": "admin", "algorithm": algorithm}, false)
			if user["signing_public_key"] == agency["signing_public_key"] {
				t.Fatal("user reused agency identity")
			}
		})
	}
}

func TestV62ParametersAndRequiredVerification(t *testing.T) {
	b, s := newTestBackend(t)
	agency := request(t, b, s, "setup", map[string]interface{}{"pqc": true, "ml_dsa_parameter_set": 44}, false)
	user := request(t, b, s, "genkey", map[string]interface{}{"attributes": "admin"}, false)
	plain := base64.StdEncoding.EncodeToString([]byte("V3 payload"))
	ct := request(t, b, s, "encrypt", map[string]interface{}{"plaintext": plain, "policy": "admin", "public_key": agency["public_key"], "aes_bits": 128}, false)
	if ct["crypto_metadata"].(map[string]interface{})["format"] != "hybrid-v3" {
		t.Fatal("expected V3")
	}
	req := map[string]interface{}{"ciphertext": ct["ciphertext"], "secret_key": user["secret_key"], "signature_mode": "required"}
	request(t, b, s, "decrypt", req, true)
	req["pqc_public_key"] = agency["pqc_public_key"]
	if out := request(t, b, s, "decrypt", req, false); out["plaintext"] != plain {
		t.Fatal("plaintext changed")
	}
	delete(req, "pqc_public_key")
	req["signature_mode"] = "unsigned"
	request(t, b, s, "decrypt", req, true)
}

func TestV62TrustedDocumentGuard(t *testing.T) {
	b, s := newTestBackend(t)
	for _, op := range []string{"sign_document", "encrypt_and_sign_document", "decrypt_and_verify_document", "countersign_document", "update_signature_document_from_detached", "update_signature_document_from_ciphertext"} {
		// Guard precedes parsing/native work, even when payload fields are absent.
		request(t, b, s, op, map[string]interface{}{}, true)
	}
}

func TestV62AttributeGrowthUsesStoredMode(t *testing.T) {
	b, s := newTestBackend(t)
	request(t, b, s, "setup", map[string]interface{}{"scheme": "covercrypt", "mode": "classic", "config_json": testConfig}, false)
	request(t, b, s, "add_attribute", map[string]interface{}{"dimension": "Department", "attribute": "Finance", "after": "IT"}, false)
	request(t, b, s, "genkey", map[string]interface{}{"scheme": "covercrypt", "attributes": "Department::Finance Level::USER"}, false)
	request(t, b, s, "add_attribute", map[string]interface{}{"dimension": "Department", "attribute": "Finance"}, true)
}
