---
title: Authority and keys
icon: lucide/key-round
---

# Authority and keys

An authority has an ABE public key and master secret key. Publishers use the
public key to encrypt under a policy. The authority uses its master key to issue
user keys for attributes. Recipients need their user key, not the master key.

## Create and issue keys

```python
from pq_cp_abe import PqCpAbe, Scheme

abe = PqCpAbe(scheme=Scheme.AC17)
authority = abe.setup()
user_key = abe.keygen(authority.master_secret_key, "finance admin")
```

The returned values are SDK key buffers. File APIs serialize keys using the
SDK's file convention; use them rather than treating a key buffer as a key file.
Keep public/master keys from the same authority together. Re-running setup
creates an independent authority, not a replacement key that decrypts old data.

## Schemes and attributes

| Scheme | Key attributes / encryption policy | Configuration |
| --- | --- | --- |
| AC17 (FAME) | `finance admin` / `finance and admin` | Explicit scheme selection |
| TKN20 | `finance admin` / `finance and admin` | Explicit scheme selection |
| CoverCrypt | Defined attributes, for example `Department::Finance` | Dimensions JSON and KEM mode |

For CoverCrypt, use the object wrapper to keep configuration local:

```python
from pq_cp_abe import CoverCryptABE, KemMode

abe = CoverCryptABE(config={"dimensions": [
    {"name": "Department", "attributes": ["Finance", "IT"]},
    {"name": "Level", "attributes": ["Admin", "Reader"]},
]}, mode=KemMode.HYBRIDIZED)
authority = abe.setup()
user_key = abe.keygen(authority.master_secret_key,
                      "Department::Finance && Level::Admin")
```

`covercrypt_setup(config_json, mode=...)` is the functional alternative.
Native/CLI integrations can use `HCPABE_COVERCRYPT_CONFIG` and
`HCPABE_COVERCRYPT_MODE`; the CLI does not automatically load `.env` files.
Do not change process-wide configuration concurrently for unrelated tenants.

## Signing keys and user identities

`setup_with_signing` adds a server/authority ML-DSA verification/signing pair to
the two ABE keys. That signing secret belongs to the authority. Each user who
signs a PDF creates an independent `SignatureKey` or
[user profile](../../post-quantum-digital-signature/user-profiles.md).
Do not distribute the authority signing secret with ABE user keys.

## Update an authority

CoverCrypt `add_dimension` / `add_attribute` return updated public and master
keys; persist both together. The functional layer also offers
`covercrypt_add_dimension_with_mode`. Growth adds vocabulary; it does not revoke
existing keys or erase access to copies already held by users.

For managed authority revisions and operational rekey workflows use the
[Vault authority integration](../../integrations/vault-authority.md).
Store authority identifiers/revisions alongside application records. Backup
the keys needed for old ciphertext before rotating or migrating stored data.


## JavaScript / TypeScript equivalent

```js
import { PqCpAbe, Scheme } from '@wanthinnn/pq-cp-abe';

const abe = await PqCpAbe.create({ scheme: Scheme.AC17 });
const authority = abe.setup();
const userKey = abe.keygen({ masterSecretKey: authority.masterSecretKey, attributes: 'finance admin' });
```

## Per-user signing keys

The two ML-DSA keys returned by `setup_with_signing` / `setupWithSigning` belong
to the server/agency. Never share that private key among users.
`keygen_with_signing` / `keygenWithSigning` preserve attribute-based ABE issuance
and also generate a unique, independent signing pair for each user:

```python
from pq_cp_abe import PqCpAbe, Scheme, SignatureAlgorithm

abe = PqCpAbe(scheme=Scheme.AC17)
authority = abe.setup_with_signing()
with abe.keygen_with_signing(authority.master_secret_key, "finance admin",
                             algorithm=SignatureAlgorithm.ML_DSA_87) as user:
    abe_user_key = user.secret_key
    verification_key = user.public_key
    signature = user.signer.sign(b"user approval")
```

```js
import { PqCpAbe, Scheme, SignatureAlgorithm } from '@wanthinnn/pq-cp-abe';
const abe = await PqCpAbe.create({ scheme: Scheme.AC17 });
const authority = abe.setupWithSigning();
const user = abe.keygenWithSigning({ masterSecretKey: authority.masterSecretKey,
  attributes: 'finance admin', algorithm: SignatureAlgorithm.ML_DSA_87 });
try {
  const abeUserKey = user.secretKey, verificationKey = user.publicKey;
  const signature = user.signer.sign(new TextEncoder().encode('user approval'));
} finally { user.close(); }
```

The result owns the signer; closing it frees the signing handle, not arbitrary
copies of exported bytes. Attributes constrain ABE decryption only. A signature
is not evidence of the attributes without enrollment/certificate/application
validation. These calls generate the signing secret in the **calling process**.
For a secret never seen by the authority, issue the ABE key there, then create a
`UserProfile` or `SignatureKey` on the user's device and enroll its public key.
Existing `keygen` still returns only an ABE user key for compatibility.

The combined keygen now delegates to the native
`hybrid_cpabe_genkeyBuffer_with_signing` entry point. Clients receiving only an
issued ABE key can use `abe.create_user_keys` / `abe.createUserKeys`, backed by
`hybrid_cpabe_createUserKeysBuffer_with_signing`, to generate their signer
locally. See [user key provisioning](user-key-provisioning.md) for all three languages, ownership, and version-compatibility requirements. These APIs require matching 6.2 native/WASM artifacts; older 6.1 binaries do not expose the new user-key provisioning exports.
