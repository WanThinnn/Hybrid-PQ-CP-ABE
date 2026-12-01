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
from pq_cp_abe import PqCpAbe, Scheme, SignatureKey, SignatureAlgorithm, DocumentFormat

abe = PqCpAbe(scheme=Scheme.AC17)
authority = abe.setup()
now = int(time.time())
with abe.keygen_with_signing(authority.master_secret_key, "finance admin",
                             algorithm=SignatureAlgorithm.ML_DSA_87) as user:
    certificate = user.signer.issue_certificate("CN=Finance approver",
                                               not_before=now-60, not_after=now+3600)
    encrypted = abe.encrypt_and_sign_document(authority.public_key,
        Path("input.pdf").read_bytes(), "finance and admin", signer=user.signer,
        certificate=certificate, format=DocumentFormat.PDF)
    Path("report.ct").write_bytes(encrypted)
    signed_pdf = abe.decrypt_and_verify_document(user.secret_key, encrypted,
                                                 expected_certificate=certificate)
    assert SignatureKey.verify_document(signed_pdf, certificate) == SignatureAlgorithm.ML_DSA_87
    Path("signed-report.pdf").write_bytes(signed_pdf)
```

`signed-report.pdf` includes the CMS signature. To keep the same signing identity
across restarts, store `user.signer.export()` securely and load it with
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


## JavaScript / TypeScript equivalent

```js
import { PqCpAbe, Scheme, SignatureAlgorithm } from '@wanthinnn/pq-cp-abe';
import { readFile, writeFile } from 'node:fs/promises';
const abe = await PqCpAbe.create({ scheme: Scheme.AC17 });
const authority = abe.setup();
const user = abe.keygenWithSigning({ masterSecretKey: authority.masterSecretKey,
  attributes: 'finance admin', algorithm: SignatureAlgorithm.ML_DSA_87 });
try {
  const now = Math.floor(Date.now()/1000);
  const certificate = user.signer.issueCertificate({ subject: 'CN=Finance approver', notBefore: now-60, notAfter: now+3600 });
  const ciphertext = abe.encryptAndSignDocument({ publicKey: authority.publicKey,
    document: new Uint8Array(await readFile('input.pdf')), policy: 'finance and admin', signer: user.signer, certificate });
  await writeFile('report.ct', ciphertext);
  const document = abe.decryptAndVerifyDocument({ secretKey: user.secretKey, ciphertext, expectedCertificate: certificate });
  user.signer.verifyDocument({ document, expectedCertificate: certificate });
  await writeFile('signed-report.pdf', document);
} finally { user.close(); }
```
