---
title: Encrypt files
icon: lucide/files
---

# Encrypt a finance report

This complete Python example creates a new AC17 authority, grants a finance
administrator a key, and encrypts a report requiring both attributes. Run it in
a fresh directory with the matching SDK installed.

```python
from pathlib import Path
import base64
from pq_cp_abe import PqCpAbe, Scheme

abe = PqCpAbe(scheme=Scheme.AC17)
authority = abe.setup()
user_key = abe.keygen(authority.master_secret_key, "finance admin")
# SDK file convention: outer Base64 over returned key buffers.
Path("finance_pk.key").write_bytes(base64.b64encode(authority.public_key))
Path("finance_msk.key").write_bytes(base64.b64encode(authority.master_secret_key))
Path("admin.key").write_bytes(base64.b64encode(user_key))
Path("report.txt").write_text("Finance report: approved budget", encoding="utf-8")
encrypted = abe.encrypt(authority.public_key, Path("report.txt").read_bytes(),
                        "finance and admin", aes_key_bits=256)
Path("report.ct").write_bytes(encrypted)
Path("recovered.txt").write_bytes(abe.decrypt(user_key, Path("report.ct").read_bytes()))
assert Path("recovered.txt").read_bytes() == Path("report.txt").read_bytes()
```

Keep `finance_msk.key` with the authority; send `admin.key` only to its intended
recipient. A user with only `finance` cannot satisfy `finance and admin`.
This example encrypts data without an author's digital signature.

For full Node and CoverCrypt file tutorials see
[Python file encryption](../../bindings/python/encrypt-files.md) and
[JavaScript file encryption](../../bindings/wasm/encrypt-files.md).


## JavaScript / TypeScript equivalent

```js
import { PqCpAbe, Scheme } from '@wanthinnn/pq-cp-abe';

const abe = await PqCpAbe.create({ scheme: Scheme.AC17 });
const authority = abe.setup();

const { readFile, writeFile } = await import('node:fs/promises');
const secretKey = abe.keygen({ masterSecretKey: authority.masterSecretKey, attributes: 'finance admin' });
await writeFile('finance_pk.key', Buffer.from(authority.publicKey).toString('base64'));
await writeFile('finance_msk.key', Buffer.from(authority.masterSecretKey).toString('base64'));
await writeFile('admin.key', Buffer.from(secretKey).toString('base64'));
await writeFile('report.txt', 'Finance report: approved budget');
const ciphertext = abe.encrypt({ publicKey: authority.publicKey, plaintext: new Uint8Array(await readFile('report.txt')),
  policy: 'finance and admin', aesKeyBits: 256 });
await writeFile('report.ct', ciphertext);
await writeFile('recovered.txt', abe.decrypt({ secretKey, ciphertext: new Uint8Array(await readFile('report.ct')) }));
```
