# CSR and certificate operations

| Operation | Required fields | Returned field |
| --- | --- | --- |
| `verify_csr` | `csr`, `public_key` | `verified` |
| `issue_certificate` | `csr`, `public_key`, `subject_name`, `issuer_certificate`, `not_before`, `not_after` | `certificate` |
| `verify_certificate_chain` | `certificate`, `anchor`, `verification_time` | `verified` |

Verification and CSR routes accept `algorithm` (default 87); detached migration
uses `old_algorithm` and optional Base64 `old_context`. Signing routes use the
stored agency identity, not a request private key. Document routes accept
`format=pdf` (the current default and only adapter), `signature_index=0`,
`require_current_revision=true`. Unsupported formats fail. Verification times
and certificate validity fields are decimal Unix-second strings. Chain arrays
are ordered Base64 DER certificates; for chain verification exclude leaf and
anchor. Sign/encrypt/countersign accept `chain`; ABE operations accept `scheme`
(default ac17) and `aes_bits` (default 256). `abe_public_key` is Base64 actual
SDK key bytes, not a Vault authority reference. Issuance defaults `is_ca=false`.

Certificate issuance verifies CSR proof against the supplied subject key, then
uses explicit subject name/validity. An authorized issuer must approve these
claims; this is not an automatic identity-registration or full Vault PKI engine.
Chain verification is the SDK's restricted explicit-chain verifier; it performs
no general path building, OCSP or CRL lookup. Extracting a certificate does not
establish trust. Expected certificates/anchors/algorithms come from trusted
application configuration, not from the unverified request itself.

[Authority](authority.md) · [Signatures](signatures.md) · [Documents](documents.md) · [Certificates](certificates.md) · [User keys](user-keys.md) · [Testing](testing.md)
