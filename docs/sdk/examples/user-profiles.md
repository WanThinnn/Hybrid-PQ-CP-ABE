---
title: User profiles
icon: lucide/contact-round
---

# Persist a user's keys

Run in a fresh directory. The ABE key is issued by the authority; the signing
key is generated locally for this user, independently of the authority.

```python
from pathlib import Path
import time
from pq_cp_abe import (Scheme, PqCpAbe, UserProfile,
                      SignatureAlgorithm, SignatureKey)

abe = PqCpAbe(scheme=Scheme.AC17)
authority = abe.setup()
user_key = abe.keygen(authority.master_secret_key, "finance admin")
with UserProfile.create("finance-user", user_key, SignatureAlgorithm.ML_DSA_87) as profile:
    csr = profile.csr("CN=Finance approver")
    Path("finance-user.csr").write_bytes(csr)
    signature = profile.sign(b"approval", context=b"approval-v1")
    assert SignatureKey.verify(b"approval", signature, profile.public_key,
                            profile.algorithm, context=b"approval-v1")

# Later, in the same user's protected environment:
with UserProfile("finance-user") as profile:
    now = int(time.time())
    cert = profile.certificate("CN=Local demo", not_before=now-60, not_after=now+3600)
    signed = profile.sign_document(Path("input.pdf").read_bytes(), cert)
    Path("profile-signed.pdf").write_bytes(signed)
```

The last step requires `input.pdf`. In production use the CA-issued certificate
for the profile's CSR/public key, rather than the local demo certificate.

`user.key`, `signing.key`, `signing-public.key` and `profile.meta` are separate
files. Secret files are unencrypted; no extra wrapping key is generated.
Creation protects the directory with Windows ACLs or POSIX modes. Protect
backups and transferred copies too. See the complete
[profile contract](../../post-quantum-digital-signature/user-profiles.md).


## JavaScript / TypeScript equivalent

```js
import { PqCpAbe, UserProfile, SignatureKey, Scheme, SignatureAlgorithm } from '@wanthinnn/pq-cp-abe';
import { readFile } from 'node:fs/promises';
const abe = await PqCpAbe.create({ scheme: Scheme.AC17 });
const authority = abe.setup();
const abeUserKey = abe.keygen({ masterSecretKey: authority.masterSecretKey, attributes: 'finance admin' });
const profile = await UserProfile.create({ native: abe.native, directory: '/finance-user', abeUserKey,
  algorithm: SignatureAlgorithm.ML_DSA_87 });
try {
  const now = Math.floor(Date.now()/1000);
  const certificate = profile.certificate({ subject: 'CN=Finance approver', notBefore: now-60, notAfter: now+3600 });
  const document = profile.signDocument(new Uint8Array(await readFile('input.pdf')), certificate);
  const verifier = new SignatureKey(abe.native, { verificationOnly: true });
  try { verifier.verifyDocument({ document, expectedCertificate: certificate }); }
  finally { verifier.close(); }
} finally { profile.close(); }
const reloaded = await UserProfile.load('/finance-user', { native: abe.native });
reloaded.close();
```
