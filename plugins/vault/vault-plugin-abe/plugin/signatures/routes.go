// SPDX-License-Identifier: Apache-2.0
package signatures

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/WanThinnn/Hybrid-PQ-CP-ABE/plugins/vault/vault-plugin-abe/plugin/signatures/native"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

// Authority is a borrowed view valid only inside WithAuthority's callback.
type Authority struct {
	Scheme                                     string
	Master, Secret, LegacyPublic, LegacySecret []byte
	LegacyParameter                            int
}
type WithAuthority func(context.Context, *logical.Request, func(Authority) (*logical.Response, error)) (*logical.Response, error)

// Per-route schemas keep ciphertext-only endpoints independent of ABE secrets.
func Paths(authority WithAuthority) []*framework.Path {
	definitions := map[string]string{
		"sign":                                      "message",
		"verify":                                    "message signature public_key",
		"sign_ciphertext":                           "ciphertext metadata",
		"verify_ciphertext":                         "envelope metadata public_key",
		"sign_document":                             "document certificate",
		"verify_document":                           "document expected_certificate",
		"document_certificate":                      "document",
		"encrypt_and_sign_document":                 "document certificate abe_public_key policy",
		"decrypt_and_verify_document":               "ciphertext secret_key expected_certificate",
		"countersign_document":                      "ciphertext secret_key expected_certificate certificate abe_public_key policy",
		"update_signature_document_from_detached":   "document certificate old_public_key old_signature",
		"update_signature_document_from_ciphertext": "ciphertext secret_key old_verify_key certificate",
		"verify_csr":                                "csr public_key",
		"issue_certificate":                         "csr public_key subject_name issuer_certificate",
		"verify_certificate_chain":                  "certificate anchor",
		"genkey_with_signing":                       "attributes scheme",
	}
	var paths []*framework.Path
	for name, required := range definitions {
		op := name
		fields := map[string]*framework.FieldSchema{}
		for _, n := range strings.Fields(required) {
			fields[n] = &framework.FieldSchema{Type: framework.TypeString, Required: true}
		}
		for _, n := range []string{"old_context", "format"} {
			fields[n] = &framework.FieldSchema{Type: framework.TypeString}
		}
		for n, defaultValue := range map[string]int{"algorithm": 87, "old_algorithm": 87, "aes_bits": 256, "signature_index": 0} {
			fields[n] = &framework.FieldSchema{Type: framework.TypeInt, Default: defaultValue}
		}
		if _, ok := fields["scheme"]; !ok {
			fields["scheme"] = &framework.FieldSchema{Type: framework.TypeString, Default: "ac17"}
		}
		for _, n := range []string{"verification_time", "not_before", "not_after"} {
			fields[n] = &framework.FieldSchema{Type: framework.TypeString, Description: "Unix seconds as decimal string"}
		}
		fields["require_current_revision"] = &framework.FieldSchema{Type: framework.TypeBool, Default: true}
		fields["is_ca"] = &framework.FieldSchema{Type: framework.TypeBool, Default: false}
		fields["trusted_server"] = &framework.FieldSchema{Type: framework.TypeBool, Default: false}
		fields["chain"] = &framework.FieldSchema{Type: framework.TypeStringSlice, Description: "Ordered Base64 DER intermediates; max 16"}
		paths = append(paths, &framework.Path{Pattern: op, Fields: fields, Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
				return handle(authority, ctx, req, d, op, required)
			}},
		}, HelpSynopsis: "SDK 6.2 " + strings.ReplaceAll(op, "_", " ")})
	}
	return paths
}

func handle(authority WithAuthority, ctx context.Context, req *logical.Request, d *framework.FieldData, op, required string) (*logical.Response, error) {
	fail := func(e error) (*logical.Response, error) { return logical.ErrorResponse(e.Error()), nil }
	// This opt-in is a deployment assertion, not authorization. ACLs must separately
	// restrict every plaintext-capable route; opaque routes never call decrypt.
	plaintext := op == "sign_document" || op == "encrypt_and_sign_document" || op == "decrypt_and_verify_document" || op == "countersign_document" || strings.HasPrefix(op, "update_signature_document")
	if plaintext && !d.Get("trusted_server").(bool) {
		return fail(fmt.Errorf("operation requires trusted_server=true and plaintext access"))
	}
	r := native.Request{Text: map[string]string{}, Algorithm: d.Get("algorithm").(int), OldAlgorithm: d.Get("old_algorithm").(int), AES: d.Get("aes_bits").(int), Current: d.Get("require_current_revision").(bool), CA: d.Get("is_ca").(bool), Chain: d.Get("chain").([]string)}
	for _, n := range strings.Fields(required) {
		v := d.Get(n).(string)
		if strings.TrimSpace(v) == "" {
			return fail(fmt.Errorf("%s is required", n))
		}
		r.Text[n] = v
	}
	r.Text["old_context"] = d.Get("old_context").(string)
	if f := d.Get("format").(string); f != "" && f != "pdf" {
		return fail(fmt.Errorf("only explicit format pdf is supported"))
	}
	if !native.ValidAlgorithm(r.Algorithm) || !native.ValidAlgorithm(r.OldAlgorithm) {
		return fail(fmt.Errorf("invalid algorithm"))
	}
	if r.AES != 128 && r.AES != 192 && r.AES != 256 {
		return fail(fmt.Errorf("invalid aes_bits"))
	}
	index := d.Get("signature_index").(int)
	if index < 0 {
		return fail(fmt.Errorf("invalid signature_index"))
	}
	r.Index = uint64(index)
	for n, p := range map[string]*uint64{"verification_time": &r.Time, "not_before": &r.NotBefore, "not_after": &r.NotAfter} {
		text := d.Get(n).(string)
		if text != "" {
			v, e := strconv.ParseUint(text, 10, 64)
			if e != nil {
				return fail(fmt.Errorf("invalid %s", n))
			}
			*p = v
		}
	}
	if (op == "verify_document" || op == "decrypt_and_verify_document" || op == "countersign_document" || op == "verify_certificate_chain") && r.Time == 0 {
		return fail(fmt.Errorf("verification_time is required"))
	}
	if op == "issue_certificate" && (r.NotBefore == 0 || r.NotAfter <= r.NotBefore) {
		return fail(fmt.Errorf("invalid certificate validity"))
	}

	scheme, ok := map[string]int{"ac17": 0, "tkn20": 1, "covercrypt": 2}[d.Get("scheme").(string)]
	if !ok {
		return fail(fmt.Errorf("unsupported scheme"))
	}
	r.Scheme = scheme
	execute := func(state Authority) (*logical.Response, error) {
		r.Secret = state.Secret
		r.LegacyPublic = state.LegacyPublic
		r.LegacySecret = state.LegacySecret
		r.LegacyParameter = state.LegacyParameter
		if op == "genkey_with_signing" {
			if len(state.Master) == 0 || state.Scheme != d.Get("scheme").(string) {
				return fail(fmt.Errorf("authority missing or scheme mismatch"))
			}
			value, err := native.Provision(state.Master, r.Text["attributes"], r.Scheme, r.Algorithm)
			if err != nil {
				return fail(err)
			}
			value["scheme"] = state.Scheme
			return &logical.Response{Data: value}, nil
		}
		value, err := native.Run(op, r)
		if err != nil {
			return fail(err)
		}
		return &logical.Response{Data: value}, nil
	}
	switch op {
	case "verify", "verify_ciphertext", "verify_document", "document_certificate", "decrypt_and_verify_document", "verify_csr", "verify_certificate_chain":
		// Public verification and caller-key decryption never load agency/MSK secrets.
		return execute(Authority{})
	default:
		return authority(ctx, req, execute)
	}
}
