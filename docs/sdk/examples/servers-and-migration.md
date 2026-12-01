---
title: Servers and migration
icon: lucide/server
---

# Server signatures and migration

Provide `input.pdf`. This complete example keeps the authority signing pair on
the agency side and provisions a distinct user signing pair alongside the user's
ABE key. The self-signed demo certificates are pinned explicitly.

```python
import base64
from pathlib import Path
import time
from pq_cp_abe import PqCpAbe, Scheme, SignatureKey, SignatureAlgorithm

abe = PqCpAbe(scheme=Scheme.AC17)
authority = abe.setup_with_signing(ml_dsa_parameter_set=87)
original_pdf = Path("input.pdf").read_bytes()
now = int(time.time())
with abe.keygen_with_signing(authority.master_secret_key, "finance admin",
                             algorithm=SignatureAlgorithm.ML_DSA_65_ED25519) as user, \
     SignatureKey.from_ml_dsa(base64.b64decode(authority.verification_key),
                             base64.b64decode(authority.signing_key), 87) as server:
    signer, user_key = user.signer, user.secret_key
    certificate = signer.issue_certificate("CN=User", not_before=now-60, not_after=now+3600)
    server_cert = server.issue_certificate("CN=Agency", not_before=now-60, not_after=now+3600)
    encrypted = abe.encrypt_and_sign_document(authority.public_key, original_pdf, "finance and admin",
        signer=signer, certificate=certificate)

    # Trusted agency: allowed to receive user_key and inspect the PDF.
    updated = abe.countersign_document(authority.public_key, user_key, encrypted, "finance and admin",
        signer=server, user_certificate=certificate, server_certificate=server_cert)
    final_pdf = abe.decrypt_and_verify_document(user_key, updated, expected_certificate=server_cert, index=1)
    SignatureKey.verify_document(final_pdf, certificate, index=0, require_current_revision=False)
    SignatureKey.verify_document(final_pdf, server_cert, index=1)

    # Alternative: an untrusted server only receives encrypted and metadata.
    metadata = b"example request; replace with replay metadata in production"
    envelope = server.sign_ciphertext(encrypted, metadata=metadata)
    assert SignatureKey.verify_ciphertext(envelope, server.public_key, server.algorithm,
                             expected_metadata=metadata) == encrypted

    # Detached upgrade: exact original bytes/context, verified then newly signed.
    old_context = b"old-approval-v1"
    detached = signer.sign(original_pdf, context=old_context)
    upgraded = signer.update_detached(original_pdf, detached, signer.public_key,
        signer.algorithm, certificate, old_context=old_context)
    SignatureKey.verify_document(upgraded, certificate)

    # Existing payload workflow: its signature is not a PDF CMS signature.
    old_ciphertext = abe.encrypt_and_sign(authority.public_key, authority.signing_key,
        original_pdf, "finance and admin",
        aes_key_bits=256, ml_dsa_parameter_set=87)
    migrated = abe.update_legacy_ciphertext(old_ciphertext, user_key, authority.verification_key,
                                               signer=signer, certificate=certificate)
    SignatureKey.verify_document(migrated, certificate)
```

## JavaScript / TypeScript equivalent

```js
import { PqCpAbe, SignatureKey, Scheme, SignatureAlgorithm } from '@wanthinnn/pq-cp-abe';
import { readFile } from 'node:fs/promises';
const abe = await PqCpAbe.create({ scheme: Scheme.AC17 });
const authority = abe.setupWithSigning({ mlDsaParameterSet: 87 });
const user = abe.keygenWithSigning({ masterSecretKey: authority.masterSecretKey,
  attributes: 'finance admin', algorithm: SignatureAlgorithm.ML_DSA_65_ED25519 });
const decode = value => new Uint8Array(Buffer.from(new TextDecoder().decode(value), 'base64'));
const server = await SignatureKey.fromMlDsa({ publicKey: decode(authority.verificationKey),
  secretKey: decode(authority.signingKey), parameterSet: 87 }, { native: abe.native });
try {
  const now = Math.floor(Date.now()/1000), document = new Uint8Array(await readFile('input.pdf'));
  const certificate = user.signer.issueCertificate({ subject: 'CN=User', notBefore: now-60, notAfter: now+3600 });
  const serverCertificate = server.issueCertificate({ subject: 'CN=Agency', notBefore: now-60, notAfter: now+3600 });
  const ciphertext = abe.encryptAndSignDocument({ publicKey: authority.publicKey, document,
    policy: 'finance and admin', signer: user.signer, certificate });
  const updated = abe.countersignDocument({ publicKey: authority.publicKey, secretKey: user.secretKey,
    ciphertext, policy: 'finance and admin', signer: server, userCertificate: certificate, serverCertificate });
  const final = abe.decryptAndVerifyDocument({ secretKey: user.secretKey, ciphertext: updated,
    expectedCertificate: serverCertificate, index: 1 });
  user.signer.verifyDocument({ document: final, expectedCertificate: certificate, requireCurrentRevision: false });
  const metadata = new TextEncoder().encode('example only; use replay metadata in production');
  const envelope = server.signCiphertext(ciphertext, { metadata });
  server.verifyCiphertext({ envelope, serverPublicKey: server.publicKey, algorithm: server.algorithm, expectedMetadata: metadata });
  const oldSignature = user.signer.sign(document);
  const upgraded = user.signer.updateDetached({ pdf: document, oldSignature, oldPublicKey: user.publicKey,
    oldAlgorithm: user.signer.algorithm, newCertificate: certificate });
  user.signer.verifyDocument({ document: upgraded, expectedCertificate: certificate });
  const old = abe.encryptAndSign({ publicKey: authority.publicKey, signingKey: authority.signingKey,
    plaintext: document, policy: 'finance and admin', aesKeyBits: 256, mlDsaParameterSet: 87 });
  const migrated = abe.updateLegacyCiphertext({ secretKey: user.secretKey, ciphertext: old,
    oldVerificationKey: authority.verificationKey, signer: user.signer, certificate });
  user.signer.verifyDocument({ document: migrated, expectedCertificate: certificate });
} finally { user.close(); server.close(); }
```

## Trust and migration rules

- A trusted server is explicitly authorized to hold an ABE user key, inspect the
  PDF and append its agency signature. Verify the old revision separately from
  the final signature; allowing an old revision does not approve later changes.
- An untrusted server gets only ciphertext and metadata. Its signature attests
  the package, not its plaintext. The static example metadata is not a replay
  policy: use [persistent admission](../../post-quantum-digital-signature/replay-protection.md).
- Detached migration verifies the exact old bytes/context. Legacy ciphertext
  migration verifies the old signed payload, then makes a **new** embedded
  signature. It returns document bytes, not a newly encrypted ciphertext.
- Keep the originals and their provenance. Attributes govern ABE decryption;
  a signing key alone does not certify the user's attributes or identity.
- `keygen_with_signing` / `keygenWithSigning` generate keys where called. For
  signing secrets that never enter the authority process, issue only the ABE
  key there and create a `UserProfile` on the user's device instead.
