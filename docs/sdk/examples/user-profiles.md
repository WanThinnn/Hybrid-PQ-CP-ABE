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
from pq_cp_abe import (Scheme, setup, generate_secret_key, UserProfile,
                      SignatureAlgorithm, verify_signature)

authority = setup(scheme=Scheme.AC17)
user_key = generate_secret_key(authority.master_secret_key, "finance admin", scheme=Scheme.AC17)
with UserProfile.create("finance-user", user_key, SignatureAlgorithm.ML_DSA_87) as profile:
    csr = profile.csr("CN=Finance approver")
    Path("finance-user.csr").write_bytes(csr)
    signature = profile.sign(b"approval", context=b"approval-v1")
    assert verify_signature(b"approval", signature, profile.public_key,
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
