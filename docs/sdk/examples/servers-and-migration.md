---
title: Servers and migration
icon: lucide/server
---

# Server signatures and migration

The following fragments continue the [PDF example](sign-and-encrypt-pdf.md)
inside a context where `encrypted`, `certificate`, `user_key` and `authority`
are available. `server` is a separately provisioned `SignatureKey` and
`server_cert` is its matching certificate. Never give an untrusted server
`user_key` or the user's signing key.

For a complete runnable workflow, provide `input.pdf` and use:

```python
import base64
from pathlib import Path
import time
from pq_cp_abe import (Scheme, SignatureKey, SignatureAlgorithm, setup_with_signing,
                      generate_secret_key, encrypt_and_sign, verify_document,
                      decrypt_and_verify_document, verify_ciphertext)

authority = setup_with_signing(scheme=Scheme.AC17, ml_dsa_parameter_set=87)
user_key = generate_secret_key(authority.master_secret_key, "finance admin", scheme=Scheme.AC17)
original_pdf = Path("input.pdf").read_bytes()
now = int(time.time())
with SignatureKey.generate(SignatureAlgorithm.ML_DSA_65_ED25519) as signer, \
     SignatureKey.from_ml_dsa(base64.b64decode(authority.verification_key),
                             base64.b64decode(authority.signing_key), 87) as server:
    certificate = signer.issue_certificate("CN=User", not_before=now-60, not_after=now+3600)
    server_cert = server.issue_certificate("CN=Agency", not_before=now-60, not_after=now+3600)
    encrypted = signer.encrypt_and_sign_document(original_pdf, certificate,
        authority.public_key, "finance and admin", scheme=Scheme.AC17)

    # Trusted agency: allowed to receive user_key and inspect the PDF.
    updated = server.countersign_document(encrypted, certificate, server_cert,
        user_key, authority.public_key, "finance and admin", scheme=Scheme.AC17)
    final_pdf = decrypt_and_verify_document(user_key, updated, server_cert, index=1)
    verify_document(final_pdf, certificate, index=0, require_current_revision=False)
    verify_document(final_pdf, server_cert, index=1)

    # Alternative: an untrusted server only receives encrypted and metadata.
    metadata = b"example request; replace with replay metadata in production"
    envelope = server.sign_ciphertext(encrypted, metadata=metadata)
    assert verify_ciphertext(envelope, server.public_key, server.algorithm,
                             expected_metadata=metadata) == encrypted

    # Detached upgrade: exact original bytes/context, verified then newly signed.
    old_context = b"old-approval-v1"
    detached = signer.sign(original_pdf, context=old_context)
    upgraded = signer.update_detached(original_pdf, detached, signer.public_key,
        signer.algorithm, certificate, old_context=old_context)
    verify_document(upgraded, certificate)

    # Existing payload workflow: its signature is not a PDF CMS signature.
    old_ciphertext = encrypt_and_sign(authority.public_key, authority.signing_key,
        original_pdf, "finance and admin", scheme=Scheme.AC17,
        aes_key_bits=256, ml_dsa_parameter_set=87)
    migrated = signer.update_legacy_ciphertext(old_ciphertext, user_key,
                                               authority.verification_key, certificate)
    verify_document(migrated, certificate)
```

The smaller fragments below describe the individual steps. Each references
values supplied by the complete example; `new_cert` means the certificate for
the key making the new migration signature.

## Trusted server: append an agency PDF signature

```python
from pq_cp_abe import decrypt_and_verify_document, verify_document, Scheme

updated = server.countersign_document(
    encrypted, certificate, server_cert, user_key,
    authority.public_key, "finance and admin", scheme=Scheme.AC17)
final_pdf = decrypt_and_verify_document(user_key, updated, server_cert, index=1)
verify_document(final_pdf, certificate, index=0, require_current_revision=False)
verify_document(final_pdf, server_cert, index=1)
```

This server is authorized to see plaintext. The SDK verifies the original
signature before/after the incremental update. The first signature covers its
earlier revision; the second covers the final PDF. Certification/field-lock
policies outside the adapter's supported profile are rejected.

## Untrusted server: sign opaque ciphertext

```python
from pq_cp_abe import verify_ciphertext

metadata = b"tenant=finance;audience=filing;request=example-only"
envelope = server.sign_ciphertext(encrypted, metadata=metadata)
recovered_ciphertext = verify_ciphertext(
    envelope, server.public_key, server.algorithm, expected_metadata=metadata)
assert recovered_ciphertext == encrypted
```

The static example metadata is not a replay policy. Production needs a fresh
request ID, bounded lifetime and atomic persistent admission. Use the
[replay guide and runnable SQLite reference](../../post-quantum-digital-signature/replay-protection.md).
The outer signature makes no claim that the server inspected the PDF.

## Upgrade a detached signature

```python
# original_pdf, old_signature, old_public_key, old_algorithm and old_context
# are the exact historical values. signer/new_cert are the new signing identity.
upgraded_pdf = signer.update_detached(
    original_pdf, old_signature, old_public_key, old_algorithm, new_cert,
    old_context=old_context)
```

The old signature must cover the supplied original bytes and context. An old
signature over a policy-bearing encrypted payload is not a detached PDF
signature; migrate the ciphertext instead:

```python
upgraded_pdf = signer.update_legacy_ciphertext(
    old_ciphertext, user_key, old_verification_key, new_cert)
```

Current migration readers handle V1 AC17 and V2/V3 for the supported schemes.
The original signing key's parameter must match its ciphertext. Migration
verifies the old payload, then creates a **new** embedded signature. It returns
PDF bytes; explicitly encrypt them again if needed. Keep the original records
and their provenance. File migration refuses overwriting its output.
