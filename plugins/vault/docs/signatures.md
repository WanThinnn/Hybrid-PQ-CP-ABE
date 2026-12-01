# Signatures and ciphertext envelopes

| Selector | Algorithm |
| --- | --- |
| 0 | ML-DSA-44 + Ed25519 |
| 1 | ML-DSA-65 + Ed25519 |
| 2 | ML-DSA-87 + Ed448 |
| 3 | ML-DSA-87 + ECDSA P-384 |
| 44 / 65 / 87 | Pure ML-DSA parameter set |

Binary request/response fields are Base64. Certificates, CSR, anchor and chain
entries are DER. New `public_key` fields are raw key bytes encoded once;
legacy `pqc_public_key` retains its existing transport/inner Base64 contract.
Legacy and expanded signature keys are distinct encodings; do not interchange.
Text policy and subject names are plain text. No filesystem paths are accepted.
New routes cap total decoded binary inputs at 16 MiB and chain length at 16;
Vault HTTP limits can be smaller. Use local SDK operations for large files.

| Operation | Required fields | Returned field |
| --- | --- | --- |
| `sign` | `message` | `signature` |
| `verify` | `message`, `signature`, `public_key` | `verified` |
| `sign_ciphertext` | `ciphertext`, `metadata` | `envelope` |
| `verify_ciphertext` | `envelope`, `metadata`, `public_key` | `ciphertext` |

Signing uses the stored agency identity. Verification accepts `algorithm` and a pinned `public_key`.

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
