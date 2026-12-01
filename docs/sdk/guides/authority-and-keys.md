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
from pq_cp_abe import setup, generate_secret_key, Scheme

authority = setup(scheme=Scheme.AC17)
user_key = generate_secret_key(
    authority.master_secret_key, "finance admin", scheme=Scheme.AC17
)
```

The returned values are SDK key buffers. File APIs serialize keys using the
SDK's file convention; use them rather than treating a key buffer as a key file.
Keep public/master keys from the same authority together. Re-running setup
creates an independent authority, not a replacement key that decrypts old data.

## Schemes and attributes

| Scheme | Key attributes / encryption policy | Configuration |
| --- | --- | --- |
| AC17 | `finance admin` / `finance and admin` | Explicit scheme selection |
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
