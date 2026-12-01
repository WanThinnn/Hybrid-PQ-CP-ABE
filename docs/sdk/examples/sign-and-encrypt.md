---
title: Sign and encrypt
icon: lucide/file-check
---

# Sign and encrypt arbitrary bytes

This uses the existing signed-payload format. It works for arbitrary binary
data; the decrypted bytes do not gain an embedded PDF/Office signature.

```python
from pq_cp_abe import PqCpAbe, Scheme

abe = PqCpAbe(scheme=Scheme.AC17)
authority = abe.setup_with_signing(ml_dsa_parameter_set=65)
user_key = abe.keygen(authority.master_secret_key, "finance admin")
message = b"Finance report\x00approved"
# Agency/server signs its own report using its authority signing key.
encrypted = abe.encrypt_and_sign(authority.public_key, authority.signing_key, message,
                                 "finance and admin", aes_key_bits=256, ml_dsa_parameter_set=65)
assert abe.decrypt_and_verify(user_key, authority.verification_key, encrypted) == message
```

Use the parameter set matching the setup signing keys. Do not replace
`decrypt_and_verify` with plain `decrypt` when a verified payload is required.
The keypair here is the authority's signing pair; independent user signing uses
`SignatureKey` or a profile.

For a signature that remains inside a PDF, use
[sign and encrypt a PDF](sign-and-encrypt-pdf.md).


## JavaScript / TypeScript equivalent

```js
import { PqCpAbe, Scheme } from '@wanthinnn/pq-cp-abe';
const abe = await PqCpAbe.create({ scheme: Scheme.AC17 });
const authority = abe.setupWithSigning({ mlDsaParameterSet: 65 });
const secretKey = abe.keygen({ masterSecretKey: authority.masterSecretKey, attributes: 'finance admin' });
const plaintext = new TextEncoder().encode('Finance report\0approved');
const ciphertext = abe.encryptAndSign({ publicKey: authority.publicKey, signingKey: authority.signingKey,
  plaintext, policy: 'finance and admin', aesKeyBits: 256, mlDsaParameterSet: 65 });
console.assert(new TextDecoder().decode(abe.decryptAndVerify({ secretKey, verificationKey: authority.verificationKey, ciphertext }))
  === new TextDecoder().decode(plaintext));
```
