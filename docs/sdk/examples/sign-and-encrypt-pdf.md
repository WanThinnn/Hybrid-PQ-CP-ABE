---
title: Sign and encrypt a PDF
icon: lucide/file-signature
---

# Sign and encrypt a PDF

Provide an existing valid `input.pdf`. This complete local example uses a
self-signed certificate that the receiving code explicitly pins. For deployment,
replace it with a CA-issued DER leaf certificate for the same signing key.

```python
from pathlib import Path
import time
from pq_cp_abe import (Scheme, SignatureKey, SignatureAlgorithm, DocumentFormat,
                      setup, generate_secret_key, decrypt_and_verify_document,
                      verify_document)

authority = setup(scheme=Scheme.AC17)
user_key = generate_secret_key(authority.master_secret_key, "finance admin", scheme=Scheme.AC17)
now = int(time.time())

with SignatureKey.generate(SignatureAlgorithm.ML_DSA_87) as signer:
    certificate = signer.issue_certificate("CN=Finance approver",
                                           not_before=now-60, not_after=now+3600)
    encrypted = signer.encrypt_and_sign_document(
        Path("input.pdf").read_bytes(), certificate, authority.public_key,
        "finance and admin", format=DocumentFormat.PDF, scheme=Scheme.AC17)
    Path("report.ct").write_bytes(encrypted)
    signed_pdf = decrypt_and_verify_document(user_key, encrypted, certificate,
                                             format=DocumentFormat.PDF)
    assert verify_document(signed_pdf, certificate) == SignatureAlgorithm.ML_DSA_87
    Path("signed-report.pdf").write_bytes(signed_pdf)
```

`signed-report.pdf` includes the CMS signature. To keep the same signing identity
across restarts, store `signer.export()` securely and load it with
`SignatureKey.from_encoded(...)`, or use a
[user profile](user-profiles.md). Exported keys are unencrypted SDK secret data.

For the native/Python/Node CLI equivalent:

```sh
pq-cp-abe signature_keygen mldsa87 signing.key signing.pub
pq-cp-abe signature_cert signing.key "CN=Finance approver" signer.der
pq-cp-abe document_encrypt --scheme ac17 finance_pk.key signing.key signer.der input.pdf "finance and admin" report.ct
pq-cp-abe document_decrypt admin.key signer.der report.ct signed-report.pdf
pq-cp-abe document_verify signer.der signed-report.pdf
```

The CLI example assumes the ABE files from [Encrypt files](encrypt-files.md).
Use a fresh destination: document file helpers refuse overwrite. See the
[PDF guide](../../post-quantum-digital-signature/README.md) for revision and trust rules.
