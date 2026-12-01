---
title: Post-Quantum PDF Signing
description: Embedded ML-DSA and composite PDF signatures, ABE encryption, trust, countersigning and migration.
icon: lucide/file-signature
---

# Post-Quantum PDF Signing

The 6.2 document workflow embeds a CMS signature into a PDF before encrypting it
with ABE. After authorized decryption and verification, the returned plaintext
is the signed PDF, including its embedded signature. This differs from the
existing signed-payload APIs, which return the original unsigned file bytes.

## Select a workflow

| Operation | Python | JavaScript (`sdk.signatures`) |
| --- | --- | --- |
| Sign a PDF | `key.sign_document(pdf, cert)` | `key.signDocument(pdf, cert)` |
| Verify a PDF | `SignatureKey.verify_document(pdf, cert)` | `signer.verifyDocument({document, expectedCertificate})` |
| Sign, embed and ABE-encrypt | `abe.encrypt_and_sign_document(..., signer=key)` | `abe.encryptAndSignDocument({..., signer: key})` |
| Decrypt and verify embedded signature | `abe.decrypt_and_verify_document(...)` | `abe.decryptAndVerifyDocument({...})` |
| Append agency signature on a trusted server | `abe.countersign_document(..., signer=key)` | `abe.countersignDocument({..., signer: key})` |
| Sign opaque ciphertext on an untrusted server | `key.sign_ciphertext(...)` | `key.signCiphertext(...)` |
| Upgrade detached signatures | `key.update_detached(...)` | `key.updateDetached({...})` |
| Upgrade signed ABE ciphertext | `abe.update_legacy_ciphertext(..., signer=key)` | `abe.updateLegacyCiphertext({..., signer: key})` |

`sign_pdf` / `verify_pdf` and JS `signPdf` / `verifyPdf` are PDF conveniences.
The document APIs use `DocumentFormat.PDF` explicitly or by default. Future
formats need their own adapters; filenames do not select a signature format.

## What is signed

The PDF adapter prepares ByteRange and CMS SignedAttrs, then the SDK signs the
required input using one of the seven signature algorithms. Pure ML-DSA signs
the DER SignedAttrs; composite CMS uses its specified prehash workflow. Do not
manually substitute the whole-file digest for the CMS signing input.

For ABE document encryption, the signed PDF is put in a signed `HCPADOC1`
package that also authenticates format, signature selector, scheme, AES parameter
and policy. The package is encrypted through the V3 ABE writer. Decryption checks
both package and embedded signature before returning document bytes.

## Certificates and revisions

- Supply a matching DER X.509 leaf certificate. `key.csr(...)` lets an external
  CA enroll the same key; `issue_certificate` is a convenience issuer, not an
  enrollment or revocation service.
- Verification requires an explicitly pinned expected certificate, a signature
  index and verification time. Certificate extraction is not a trust decision.
- Use `verify_certificate_chain` with explicit ordered intermediates and anchor
  for the implemented restricted chain profile. It does not discover paths or
  check network revocation; unsupported constraints fail closed.
- The default requires the selected signature to cover the current revision.
  For a PDF with two signatures, verify the first with
  `require_current_revision=False` and the final signature with the default.
  Allowing an old revision does not approve changes made after that revision.

## Server trust modes

```mermaid
flowchart LR
    U[User signs PDF] --> E[ABE encryption]
    E --> T[Trusted server: decrypt and verify]
    T --> A[Append agency PDF signature]
    A --> R[Re-encrypt]
    E --> N[Untrusted server: sign opaque ciphertext]
    N --> V[Recipient verifies envelope then decrypts]
```

A trusted server needs explicit authorization and an ABE user key to decrypt.
It verifies the user's signature, appends an agency signature incrementally and
re-encrypts. An untrusted server receives neither plaintext nor ABE/user private
keys; its outer `HCPACT01` signature attests the package, not the PDF content.
Signed metadata needs [persistent replay admission](replay-protection.md).

## Migration and limitations

Legacy detached/payload signatures cannot simply be copied into CMS: the signed
message differs. Migration verifies the old signature, then uses a supplied new
signing key and matching certificate to create a new embedded signature. It is
a new signing action, not preservation of the original CMS signing time.

The adapter supports approval signatures and rejects certification/field-lock
restrictions whose modification policy is not implemented. Current file helpers
are bounded-buffer operations, not streaming PDF signing. New document output
files refuse overwrite. Standard seed/PKCS#8 key serialization, general PKIX,
revocation, timestamping services and DOCX signing are not provided by these APIs.

!!! note "PDF reader support is separate from SDK verification"
    The SDK verifies all seven algorithms. The project's current compatibility
    target is ML-DSA in Edge/Chromium 150 and later; composite hybrid signatures
    are not expected to be recognized there. An unsupported reader or untrusted
    certificate can display a different result. The older Edge test recorded in
    the PKI guide is historical; this documentation update does not rerun readers.

## Continue

- [Complete sign-and-encrypt PDF example](../sdk/examples/sign-and-encrypt-pdf.md)
- [User profiles](user-profiles.md)
- [Trusted/untrusted servers and migration](../sdk/examples/servers-and-migration.md)
- [Algorithms and key formats](composite-signatures.md)
- [OpenSSL PKI integration](openssl-pki-integration.md)
- [Python reference](../bindings/python/api.md), [JavaScript reference](../bindings/wasm/api.md), [C/C++ reference](../native/api.md)

## Object workflow and key ownership

Main Python/JavaScript examples use `PqCpAbe` for ABE configuration and combined
document encryption, `SignatureKey` for independent signing, and `UserProfile`
for persisted user credentials. The authority pair from `setup_with_signing` /
`setupWithSigning` belongs to the server; each user gets a distinct pair through
`keygen_with_signing` / `keygenWithSigning`, or creates it locally in a profile.
Signing keys are independent of attributes; enrollment binds identity/rights.
Old functional APIs remain available in the API reference.
