---
title: Sign and verify
icon: lucide/file-check
---

# Sign and verify

Choose the signature layer that matches what the recipient must verify.

| Goal | API | Result |
| --- | --- | --- |
| Sign arbitrary bytes | `SignatureKey.sign` + `verify_signature` | Detached signature |
| Existing ABE signed payload | `encrypt_and_sign` + `decrypt_and_verify` | Verified original bytes |
| Signature remains inside recovered PDF | Document signing/encryption APIs | PDF with embedded CMS signature |
| Server authenticates an opaque encrypted package | `sign_ciphertext` + `verify_ciphertext` | Signed ciphertext envelope |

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
from pq_cp_abe import SignatureKey, SignatureAlgorithm, verify_signature

with SignatureKey.generate(SignatureAlgorithm.ML_DSA_65_ED25519) as key:
    signature = key.sign(b"approved report", context=b"finance-approval-v1")
    assert verify_signature(b"approved report", signature, key.public_key,
                            key.algorithm, context=b"finance-approval-v1")
```

Contexts are bytes of length 0–255. A verifier needs the same context and exact
message. Raw ML-DSA primitives remain available through `MlDsa` or `ml_dsa_*`;
they use raw primitive keys rather than ABE setup's Base64 key buffers.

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
