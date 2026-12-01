---
title: Encrypt and decrypt
icon: lucide/lock-keyhole
---

# Encrypt and decrypt

ABE protects the key material used for an AES-GCM encrypted payload. A policy
controls which user attribute keys can recover it. Ciphertext records its scheme
and format; decryption detects them automatically.

```python
from pq_cp_abe import PqCpAbe, Scheme

abe = PqCpAbe(scheme=Scheme.AC17)
authority = abe.setup()
user = abe.keygen(authority.master_secret_key, "finance admin")
encrypted = abe.encrypt(authority.public_key, b"Quarterly report", "finance and admin", aes_key_bits=256)
assert abe.decrypt(user, encrypted) == b"Quarterly report"
```

## Choose a scheme and post-quantum mode

| Choice | Meaning |
| --- | --- |
| AC17 (FAME) | Traditional pairing-based CP-ABE |
| TKN20 | Traditional pairing-based CP-ABE via CIRCL |
| CoverCrypt `CLASSIC` | Classical key encapsulation |
| CoverCrypt `POST_QUANTUM` | Post-quantum encapsulation supported by this provider |
| CoverCrypt `HYBRIDIZED` | Combines classical and post-quantum encapsulation |

CoverCrypt's integrated ML-KEM parameter set is **768**. Standalone ML-KEM
512/768/1024 selectors do not change it. Adding ML-DSA to AC17 (FAME)/TKN20 authenticates
data; it does not make their ABE confidentiality post-quantum. See the
[scheme comparison](../../architecture/scheme-comparison.md) for assumptions.

## Policies

Use attributes from the chosen authority. AC17 (FAME)/TKN20 examples use `and` and `or`;
CoverCrypt uses its defined dimensions and expressions such as
`Department::Finance && Level::Admin`. Avoid interpolating untrusted input into
policy strings. Apply application authorization before issuing attribute keys.

## Files, buffers and formats

Python `encrypt_file` / `decrypt_file`, native file entry points and CLI commands
use host paths. WASM file functions use its virtual filesystem; copy host or
browser bytes into/out of that filesystem explicitly. Buffer APIs accept bytes.
Current file helpers are not a streaming encryption interface.

Selecting `aes_key_bits` chooses a parameterized V3 writer. Legacy entry points
retain V2 semantics. Current readers accept V1/V2/V3, but old SDKs cannot read V3.
Preserve the full ciphertext, including its authenticated header. See
[parameters and wire format](../reference/parameters-and-wire-format.md).

## Authenticate the result

The ML-DSA pair from `abe.setup_with_signing()` / `abe.setupWithSigning()` is
the server/agency pair. Never distribute its private key to all recipients.
For user-submitted signed data, use `abe.keygen_with_signing(...)` /
`abe.keygenWithSigning(...)` to issue the ABE key by attributes plus a distinct
user signer, or create a profile on the user's device. See
[per-user signing keys](authority-and-keys.md#per-user-signing-keys) for ownership
and provisioning rules.

Successful AES-GCM decryption establishes payload integrity, not an author's
identity. Use [sign and verify](sign-and-verify.md) for signed arbitrary bytes,
or [PDF signing](../../post-quantum-digital-signature/README.md) when the recovered
PDF must retain an embedded signature.


## Complete file workflow

The same API works with file bytes. Continuing from the Python setup above:

```python
from pathlib import Path

Path("report.txt").write_text(
    "Finance report: approved budget",
    encoding="utf-8",
)

file_ciphertext = abe.encrypt(
    authority.public_key,
    Path("report.txt").read_bytes(),
    "finance and admin",
    aes_key_bits=256,
)
Path("report.ct").write_bytes(file_ciphertext)

Path("recovered.txt").write_bytes(
    abe.decrypt(user, Path("report.ct").read_bytes())
)

assert Path("recovered.txt").read_bytes() == Path("report.txt").read_bytes()
```

The Data Owner needs the ABE public key to encrypt. The recipient needs the ABE
user key to decrypt. Keep authority-only material at the TA.

For host-file helpers and CLI behavior, see the Python/JavaScript binding guides.

## JavaScript / TypeScript equivalent

```js
import { PqCpAbe, Scheme } from '@wanthinnn/pq-cp-abe';

const abe = await PqCpAbe.create({ scheme: Scheme.AC17 });
const authority = abe.setup();
const secretKey = abe.keygen({ masterSecretKey: authority.masterSecretKey, attributes: 'finance admin' });
const plaintext = new TextEncoder().encode('Quarterly report');
const ciphertext = abe.encrypt({ publicKey: authority.publicKey, plaintext, policy: 'finance and admin', aesKeyBits: 256 });
console.assert(new TextDecoder().decode(abe.decrypt({ secretKey, ciphertext })) === 'Quarterly report');
```
