---
title: Sign and verify
icon: lucide/file-check
---

# Sign and verify

Choose the signature layer that matches what the recipient must verify.

| Goal | API | Result |
| --- | --- | --- |
| Sign arbitrary bytes or files | `SignatureKey.sign` + `SignatureKey.verify` | Detached signature |
| Existing ABE signed payload | `abe.encrypt_and_sign` + `abe.decrypt_and_verify` | Verified original bytes |
| Signature remains inside recovered PDF | Document signing/encryption APIs | PDF with embedded CMS signature |
| Server authenticates an opaque encrypted package | `signer.sign_ciphertext` + `SignatureKey.verify_ciphertext` | Signed ciphertext envelope |

## Seven signature choices

| Python / JS enum member | Selector |
| --- | --- |
| `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87` | 44, 65, 87 |
| `ML_DSA_44_ED25519` | 0 |
| `ML_DSA_65_ED25519` | 1 |
| `ML_DSA_87_ED448` | 2 |
| `ML_DSA_87_ECDSA_P384` | 3 |

Composite verification requires both components. There is no automatic fallback
to a classical component or a different selector.

```python
from pq_cp_abe import SignatureKey, SignatureAlgorithm

with SignatureKey.generate(SignatureAlgorithm.ML_DSA_65_ED25519) as signer:
    signature = signer.sign(b"approved report", context=b"finance-approval-v1")
    assert SignatureKey.verify(b"approved report", signature, signer.public_key,
                                signer.algorithm, context=b"finance-approval-v1")
```

Contexts are bytes of length 0–255. A verifier needs the same context and exact
message. Raw ML-DSA primitives remain available through `MlDsa` or `ml_dsa_*`;
they use raw primitive keys rather than ABE setup's Base64 key buffers.

### Detached signature for any file type

`SignatureKey` signs bytes, not a filename or document format. The same API
therefore works for ZIP, DOCX, images, executables, archives, or any other file.
The signature is stored separately; only the PDF document adapter embeds a CMS
signature inside the document itself.

```python
from pathlib import Path
from pq_cp_abe import SignatureKey, SignatureAlgorithm

data = Path("archive.zip").read_bytes()
with SignatureKey.generate(SignatureAlgorithm.ML_DSA_65_ED25519) as signer:
    signature = signer.sign(data)
    Path("archive.zip.sig").write_bytes(signature)
    Path("archive.zip.pub").write_bytes(signer.public_key)
    assert SignatureKey.verify(data, signature, signer.public_key, signer.algorithm)
```

```js
import { readFile, writeFile } from 'node:fs/promises';
import { SignatureKey, SignatureAlgorithm } from '@wanthinnn/pq-cp-abe';

const signer = await SignatureKey.create({
  algorithm: SignatureAlgorithm.ML_DSA_65_ED25519,
});
try {
  const data = new Uint8Array(await readFile('archive.zip'));
  const signature = signer.sign(data);
  await writeFile('archive.zip.sig', signature);
  await writeFile('archive.zip.pub', signer.publicKey);
  console.assert(signer.verify({
    message: data,
    signature,
    publicKey: signer.publicKey,
    algorithm: signer.algorithm,
  }));
} finally {
  signer.close();
}
```

Verification must use the exact file bytes. Renaming the file does not matter;
changing even one byte does. The SDK does not define a `.sig` container format
for detached files, so the application is responsible for storing the signature,
public key or certificate, algorithm identifier and any non-empty context it uses.

## Existing sign-then-encrypt

`setup_with_signing` generates ABE authority keys and an authority signing pair.
`encrypt_and_sign` authenticates its signed payload before ABE encryption;
`decrypt_and_verify` checks it and returns the original plaintext. It does not
append a signature to the returned file. Passing a PDF does not change that.
Use [the complete example](../examples/sign-and-encrypt.md).

## Embedded signatures, certificates and trust

For PDF use [Post-Quantum PDF Signing](../../post-quantum-digital-signature/README.md).
Document signing requires a certificate whose public key matches the signing key.
Verification pins an expected leaf certificate; extraction alone does not confer
trust. CSR/issuance helpers and restricted ordered-chain verification are
available, with no automatic path discovery or network CRL/OCSP lookup.

Key handles support SDK-format persistence, not standard seed/PKCS#8 exchange.
See [algorithm details](../../post-quantum-digital-signature/composite-signatures.md),
[user profiles](../../post-quantum-digital-signature/user-profiles.md) and
[PKI integration](../../post-quantum-digital-signature/openssl-pki-integration.md).

## JavaScript / TypeScript equivalent

```js
import { SignatureKey, SignatureAlgorithm } from '@wanthinnn/pq-cp-abe';
const signer = await SignatureKey.create({ algorithm: SignatureAlgorithm.ML_DSA_65_ED25519 });
try {
  const message = new TextEncoder().encode('approved report');
  const context = new TextEncoder().encode('finance-approval-v1');
  const signature = signer.sign(message, { context });
  console.assert(signer.verify({ message, signature, context, publicKey: signer.publicKey, algorithm: signer.algorithm }));
} finally { signer.close(); }
```

The existing signed-payload example is an agency signing its own report. Do not
give that agency private key to users. For user-submitted PDFs, follow the
per-user `keygen_with_signing` / `keygenWithSigning` flow in the PDF example.
