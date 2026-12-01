---
title: Post-Quantum PDF Signing
description: Embedded ML-DSA and composite PDF signatures, ABE encryption, trust, countersigning and migration.
icon: lucide/file-signature
---

# Post-Quantum PDF Signing

The document workflow embeds a CMS signature into a PDF before encrypting it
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

## Complete sign-and-encrypt PDF workflow

Assume the TA has already provisioned:

- `abe_public_key` to the Data Owner.
- `recipient_key` to a recipient whose attributes satisfy the policy.

The Data Owner creates its signing identity locally, embeds a CMS signature, and
encrypts the signed PDF under the ABE policy:

```python
from pathlib import Path
import time

from pq_cp_abe import (
    PqCpAbe,
    Scheme,
    SignatureKey,
    SignatureAlgorithm,
)

abe = PqCpAbe(scheme=Scheme.AC17)
policy = "finance and admin"
original_pdf = Path("input.pdf").read_bytes()
now = int(time.time())

with SignatureKey.generate(
    SignatureAlgorithm.ML_DSA_87
) as signer:
    certificate = signer.issue_certificate(
        "CN=Finance approver",
        not_before=now - 60,
        not_after=now + 3600,
    )

    ciphertext = abe.encrypt_and_sign_document(
        abe_public_key,
        original_pdf,
        policy,
        signer=signer,
        certificate=certificate,
    )

    Path("report.ct").write_bytes(ciphertext)

    signed_pdf = abe.decrypt_and_verify_document(
        recipient_key,
        ciphertext,
        expected_certificate=certificate,
    )

    SignatureKey.verify_document(
        signed_pdf,
        certificate,
    )

    Path("signed-report.pdf").write_bytes(signed_pdf)
```

`signed-report.pdf` contains the embedded CMS signature. The self-issued
certificate above is only for a local demo; production systems should use their
real enrollment/trust model.

JavaScript / TypeScript uses the same object flow:

```js
const signer = await SignatureKey.create({
  algorithm: SignatureAlgorithm.ML_DSA_87,
  native: abe.native,
});

try {
  const now = Math.floor(Date.now() / 1000);
  const certificate = signer.issueCertificate({
    subject: 'CN=Finance approver',
    notBefore: now - 60,
    notAfter: now + 3600,
  });

  const ciphertext = abe.encryptAndSignDocument({
    publicKey: abePublicKey,
    document,
    policy: 'finance and admin',
    signer,
    certificate,
  });

  const signedPdf = abe.decryptAndVerifyDocument({
    secretKey: recipientKey,
    ciphertext,
    expectedCertificate: certificate,
  });

  signer.verifyDocument({
    document: signedPdf,
    expectedCertificate: certificate,
  });
} finally {
  signer.close();
}
```

### CLI equivalent

If you already have the ABE public/user key files and a signer certificate, the
native/Python/Node CLI uses the same document workflow:

```sh
pq-cp-abe signature_keygen mldsa87 signing.key signing.pub
pq-cp-abe signature_cert signing.key "CN=Finance approver" signer.der
pq-cp-abe document_encrypt --scheme ac17 finance_pk.key signing.key signer.der input.pdf "finance and admin" report.ct
pq-cp-abe document_decrypt admin.key signer.der report.ct signed-report.pdf
pq-cp-abe document_verify signer.der signed-report.pdf
```

Document file helpers refuse overwrite, so use a fresh destination.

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

### Detached-signature migration

If an older workflow produced a detached signature over the original PDF bytes,
verify that exact old signature/context and then create a new embedded PDF
signature:

```python
old_context = b"old-approval-v1"
old_signature = old_signer.sign(original_pdf, context=old_context)

upgraded_pdf = new_signer.update_detached(
    original_pdf,
    old_signature,
    old_signer.public_key,
    old_signer.algorithm,
    new_certificate,
    old_context=old_context,
)

SignatureKey.verify_document(
    upgraded_pdf,
    new_certificate,
)
```

### Legacy signed-ciphertext migration

For the older signed-payload format, verify/decrypt the old ciphertext first and
create a new embedded document signature with the supplied signer:

```python
migrated_pdf = abe.update_legacy_ciphertext(
    old_ciphertext,
    recipient_key,
    old_verification_key,
    signer=new_signer,
    certificate=new_certificate,
)

SignatureKey.verify_document(
    migrated_pdf,
    new_certificate,
)
```

JavaScript / TypeScript:

```js
const upgradedPdf = newSigner.updateDetached({
  pdf: originalPdf,
  oldSignature,
  oldPublicKey: oldSigner.publicKey,
  oldAlgorithm: oldSigner.algorithm,
  newCertificate,
  oldContext,
});

newSigner.verifyDocument({
  document: upgradedPdf,
  expectedCertificate: newCertificate,
});

const migratedPdf = abe.updateLegacyCiphertext({
  secretKey: recipientKey,
  ciphertext: oldCiphertext,
  oldVerificationKey,
  signer: newSigner,
  certificate: newCertificate,
});

newSigner.verifyDocument({
  document: migratedPdf,
  expectedCertificate: newCertificate,
});
```

`update_legacy_ciphertext` returns document bytes with the new embedded signature;
it does not return a newly ABE-encrypted ciphertext.

The adapter supports approval signatures and rejects certification/field-lock
restrictions whose modification policy is not implemented. Current file helpers
are bounded-buffer operations, not streaming PDF signing. New document output
files refuse overwrite. General PKIX, online revocation, timestamping services
and DOCX signing are not provided by these APIs. **6.2.1-beta source builds** add
default PKCS#8 keys, PKCS#12 and explicit offline CRL checks; public SDK 6.2.0
does not contain these features. See [key exchange and offline CRLs](offline-pki.md).

!!! note "PDF reader support is separate from SDK verification"
    The SDK verifies all seven algorithms. The project's current compatibility
    target is ML-DSA in Edge/Chromium 150 and later; composite hybrid signatures
    are not expected to be recognized there. An unsupported reader or untrusted
    certificate can display a different result. The older Edge test recorded in
    the PKI guide is historical; this documentation update does not rerun readers.

## Continue


- [User profiles and server trust modes](user-profiles.md)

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
