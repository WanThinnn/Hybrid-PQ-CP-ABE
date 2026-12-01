---
title: User key provisioning
icon: lucide/key-round
---

# User key provisioning

Two native workflows now back the Python/JavaScript object APIs. They create
independent per-user signing keys and never reuse the server's signing pair.

!!! note "Version compatibility"
    These workflows require native/WASM artifacts that expose the matching 6.2
    user-key APIs. A Python or JavaScript binding from this checkout must be paired
    with a native/WASM build from the same feature set; older 6.1 artifacts do not
    gain the new exports automatically. There is no silent fallback to the older
    binding-only composition.

## Choose where the signing secret is generated

| Workflow | Native C/C++ | Python | JavaScript |
| --- | --- | --- | --- |
| Provisioner creates ABE key and user signing pair | `hybrid_cpabe_genkeyBuffer_with_signing` | `abe.keygen_with_signing` | `abe.keygenWithSigning` |
| Client receives ABE key and creates its own signing pair | `hybrid_cpabe_createUserKeysBuffer_with_signing` | `abe.create_user_keys` or `UserSigningKeys.from_user_key` | `abe.createUserKeys` |
| Client creates persistent credentials | `user_profile_create` | `UserProfile.create` | `UserProfile.create` |

For a signing secret never seen by the server, the server calls ordinary
`genkey`/`keygen` and sends **only the ABE user key** through its authenticated
provisioning channel. The client then calls the second or third workflow.
The authority master key and agency private signing key remain on the server.

## Client: Python

This example assumes `user.key` is an SDK key file supplied by the server. Its
outer Base64 file layer is decoded before calling the buffer API.

```python
import base64
from pathlib import Path
from pq_cp_abe import UserSigningKeys, SignatureAlgorithm, SignatureKey

received_user_key = base64.b64decode(Path("user.key").read_bytes(), validate=True)
with UserSigningKeys.from_user_key(received_user_key,
                                  algorithm=SignatureAlgorithm.ML_DSA_87) as user:
    signature = user.signer.sign(b"client approval")
    assert SignatureKey.verify(b"client approval", signature, user.public_key, user.signer.algorithm)
    # Enroll user.public_key / user.signer.csr(...) with the appropriate CA.
    # Persist user.signer.export() securely if this identity must survive restart.
```

For an existing `PqCpAbe` object, use
`abe.create_user_keys(received_user_key, algorithm=...)` with the same result.
This call performs no authority setup or attribute-key issuance.

## Client: JavaScript / TypeScript

```js
import { readFile } from 'node:fs/promises';
import { PqCpAbe, Scheme, SignatureAlgorithm } from '@wanthinnn/pq-cp-abe';

const abe = await PqCpAbe.create({ scheme: Scheme.AC17 }); // initializes runtime, no setup()
const received = new Uint8Array(Buffer.from((await readFile('user.key', 'utf8')).trim(), 'base64'));
const user = abe.createUserKeys({ secretKey: received, algorithm: SignatureAlgorithm.ML_DSA_87 });
try {
  const message = new TextEncoder().encode('client approval');
  const signature = user.signer.sign(message);
  console.assert(user.signer.verify({ message, signature, publicKey: user.publicKey, algorithm: user.signer.algorithm }));
  // Enroll user.signer.csr(...); protect user.signer.exportKey() if persisted.
} finally { user.close(); }
```

In a browser pass the received `Uint8Array` directly instead of using Node file
I/O. The result retains a copy of the ABE buffer and an owned local signer.

## Client: C and C++

Include `hybrid_pq_cp_abe/hybrid-pq-cp-abe.h`. The same C ABI is callable from
both C and C++. `received` below is the SDK ABE buffer obtained from the server,
not an outer Base64 key-file encoding.

```c
unsigned char *abe = NULL, *public_key = NULL;
size_t abe_len = 0, public_key_len = 0;
HCPABESignatureKey *signer = NULL;
int status = hybrid_cpabe_createUserKeysBuffer_with_signing(
    received, received_len, &abe, &abe_len, &public_key, &public_key_len,
    &signer, HCPABE_SIGNATURE_MLDSA87);
/* On success: use signer with digital_signature_sign / document APIs.
 * Use digital_signature_export_key for protected application persistence.
 * Public and ABE output buffers belong to the caller. Apply the application's
 * secure-erasure policy to secret buffers before releasing them. */
if (status == HCPABE_SUCCESS) {
    digital_signature_key_free(signer);
    freeBuffer(public_key);
    freeBuffer(abe);
}
```

## Contracts and limits

- Both calls accept all seven signature selectors. Each call generates fresh
  signing keys, even when the ABE key or attributes are identical.
- Native outputs are distinct NULL/0-initialized locations. On success they
  contain an SDK ABE buffer, a **raw** signing public key and an owned signing
  handle. On failure valid initialized outputs remain empty. No wrapping key is
  introduced. Release the handle with `digital_signature_key_free`, byte outputs
  with `freeBuffer`; exported secret bytes require application protection.
- User ABE buffers are bounded to 2 MiB. The client helper copies opaque bytes;
  it does not authenticate the server, validate every backend's key encoding,
  certify attributes or bind signing identity to attributes. Actual ABE use and
  certificate enrollment remain separate checks.
- Python `UserSigningKeys` supports a context manager; JavaScript uses `close()`.
  Closing releases the signer, not arbitrary byte copies retained by the app.
- Calling the provisioner variant on a server necessarily generates that user's
  private signing key in the server process. Use the client variant to keep the
  signing secret client-local. Do not run both key-creation variants expecting
  them to share an identity.

Implementation: public wrappers in `src/hybrid-pq-cp-abe.cpp`, private logic in
`src/security/workflows/user-keys.cpp`. ABE APIs remain in the umbrella header; signature
handle operations remain in `composite-signature.h`.
