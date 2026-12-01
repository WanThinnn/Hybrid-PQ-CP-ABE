---
title: Sign and encrypt
icon: lucide/file-check
---

# Sign and encrypt arbitrary bytes

This uses the existing signed-payload format. It works for arbitrary binary
data; the decrypted bytes do not gain an embedded PDF/Office signature.

```python
from pq_cp_abe import (Scheme, setup_with_signing, generate_secret_key,
                      encrypt_and_sign, decrypt_and_verify)

keys = setup_with_signing(scheme=Scheme.AC17, ml_dsa_parameter_set=65)
user = generate_secret_key(keys.master_secret_key, "finance admin", scheme=Scheme.AC17)
message = b"Finance report\x00approved"
encrypted = encrypt_and_sign(keys.public_key, keys.signing_key, message,
                             "finance and admin", scheme=Scheme.AC17,
                             aes_key_bits=256, ml_dsa_parameter_set=65)
verified = decrypt_and_verify(user, keys.verification_key, encrypted)
assert verified == message
```

Use the parameter set matching the setup signing keys. Do not replace
`decrypt_and_verify` with plain `decrypt` when a verified payload is required.
The keypair here is the authority's signing pair; independent user signing uses
`SignatureKey` or a profile.

For a signature that remains inside a PDF, use
[sign and encrypt a PDF](sign-and-encrypt-pdf.md).
