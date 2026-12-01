# Embedded document signatures and migration

| Operation | Required fields | Returned field |
| --- | --- | --- |
| `sign_document` | `document`, `certificate` | `document` |
| `verify_document` | `document`, `expected_certificate`, `verification_time` | `verified`, `algorithm` |
| `document_certificate` | `document` | `certificate` |
| `encrypt_and_sign_document` | `document`, `certificate`, `abe_public_key`, `policy` | `ciphertext` |
| `decrypt_and_verify_document` | `ciphertext`, `secret_key`, `expected_certificate`, `verification_time` | `document` |
| `countersign_document` | `ciphertext`, `secret_key`, `expected_certificate`, `certificate`, `abe_public_key`, `policy`, `verification_time` | `ciphertext` |
| `update_signature_document_from_detached` | `document`, `certificate`, `old_public_key`, `old_signature` | `document` |
| `update_signature_document_from_ciphertext` | `ciphertext`, `secret_key`, `old_verify_key`, `certificate` | `document` |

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

Prefer `genkey` for users: issue only ABE credentials, then generate signing
keys on the client with `createUserKeysBuffer_with_signing` / Python/JS facade.
There is deliberately no HTTP equivalent of this client-local creation call.
`genkey_with_signing` is an explicit provisioner option: Vault generates and
exports a fresh user signing secret in SDK HCPASK01 format. It never reuses the
agency pair and does not certify attributes as signer identity. Protect the
response, consider Vault response wrapping, and grant this route separately.

Document mutations and decrypt+verify require `trusted_server=true`. This is
an explicit caller assertion, not authorization: restrict their Vault ACLs to
trusted deployments. A trusted countersigner verifies the existing user PDF,
adds the agency signature incrementally and re-encrypts. Migration first
verifies the old signature, then creates a new embedded signature with the
agency key; it cannot insert an old signature unchanged over different bytes.

On an untrusted-server deployment, user document signing/encryption stays on
the client. Grant only ciphertext sign/verify routes to the ingestion service;
do not grant decrypt, decrypt_with_attributes, document mutation or provisioning.
An envelope signature attests to the package, not the enclosed document.
`metadata` is compared byte-for-byte and signature verification does not prevent
replay. The application must atomically admit authenticated tenant/audience/
request IDs in its shared persistent replay store after verification, before
processing. Do not use a process-local set or a Vault Storage Get/Put pair as a
distributed uniqueness transaction. See the SDK replay-protection guide.

[Authority](authority.md) · [Signatures](signatures.md) · [Documents](documents.md) · [Certificates](certificates.md) · [User keys](user-keys.md) · [Testing](testing.md)
