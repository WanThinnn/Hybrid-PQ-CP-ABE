---
title: Python end-to-end workflow
description: A beginner-friendly Python workflow for the Trusted Authority, Data Owner and Data User roles.
icon: lucide/workflow
---

# Python end-to-end workflow

This walkthrough shows three roles:

- **Server / Trusted Authority (TA):** creates the ABE authority, keeps the authority private material, publishes the ABE public key, and issues user decryption keys from attributes.
- **Data Owner:** receives the ABE public key, creates its own signing keypair locally, signs the plaintext, and encrypts the plaintext under an access policy.
- **Data User:** receives an ABE user key from the TA, decrypts the ciphertext, and verifies the Data Owner's detached signature with a trusted signing public key.

The TA controls **who may decrypt**. The Data Owner controls its own **signing
identity**. The TA does not generate or receive the Data Owner's signing private key.

## End-to-end flow

```mermaid
sequenceDiagram
    autonumber
    participant TA as Server / Trusted Authority
    participant Owner as Data Owner
    participant User as Data User

    TA->>TA: Create ABE authority
    TA-->>Owner: ABE public key
    TA->>TA: Issue ABE user key from attributes
    TA-->>User: ABE user key

    Owner->>Owner: Generate signing keypair locally
    Owner-->>TA: Register / enroll signing public key
    Note over TA,Owner: Signing private key never leaves Owner
    TA-->>User: Trusted Owner signing public key

    Owner->>Owner: Sign plaintext
    Owner->>Owner: Encrypt plaintext with policy
    Owner-->>User: Ciphertext + detached signature

    User->>User: Decrypt with ABE user key
    User->>User: Verify plaintext with Owner public key
    Note over User: Accept only when both operations succeed
```

The signing public key must come from a trusted enrollment, registry, certificate,
or other authenticated channel. Sending an untrusted public key next to the
ciphertext does not establish the Data Owner's identity.

## Install

```sh
python -m pip install pq-cp-abe
```

This first example uses AC17 (FAME) to keep the three roles easy to see. The same role
separation applies to TKN20 and CoverCrypt.

## Complete Python example

The sections below are in one file only to make the workflow easy to run. In a
real deployment they normally execute in different services or devices.

```python
from pq_cp_abe import PqCpAbe, Scheme, SignatureKey, SignatureAlgorithm


# ============================================================
# 1. SERVER / TRUSTED AUTHORITY
# ============================================================

abe = PqCpAbe(scheme=Scheme.AC17)
authority = abe.setup()

# The public part is distributed to Data Owners.
abe_public_key = authority.public_key

# The TA decides what this Data User is allowed to decrypt.
data_user_key = abe.keygen(
    authority.master_secret_key,
    "finance analyst",
)


# ============================================================
# 2. DATA OWNER
# ============================================================

plaintext = b"Quarterly finance report"
policy = "finance and analyst"

# The Owner creates its signing identity locally.
with SignatureKey.generate(
    SignatureAlgorithm.ML_DSA_65_ED25519
) as owner_signer:

    # In production, enroll/pin this public key through a trusted channel.
    trusted_owner_public_key = owner_signer.public_key
    owner_algorithm = owner_signer.algorithm

    # Detached signature: stored separately from the data.
    signature = owner_signer.sign(plaintext)

    # Encryption requires the ABE public key, not an ABE user key.
    ciphertext = abe.encrypt(
        abe_public_key,
        plaintext,
        policy,
    )


# ============================================================
# 3. DATA USER
# ============================================================

recovered = abe.decrypt(
    data_user_key,
    ciphertext,
)

valid = SignatureKey.verify(
    recovered,
    signature,
    trusted_owner_public_key,
    owner_algorithm,
)

assert recovered == plaintext
assert valid

print(recovered.decode())
print("Signature valid:", valid)
```

Expected output:

```text
Quarterly finance report
Signature valid: True
```

## Who holds which key?

| Role | Keeps | Receives / publishes |
| --- | --- | --- |
| Server / TA | ABE authority private material | Publishes ABE public key; issues ABE user keys from attributes |
| Data Owner | Signing private key | Receives ABE public key; publishes/enrolls signing public key |
| Data User | ABE user key | Receives ciphertext, detached signature, and a trusted Data Owner signing public key |

The **Data Owner does not need an ABE user key just to encrypt**. Encryption uses
the ABE public key. ABE user keys are for parties that need to decrypt.

## What protects what?

```mermaid
flowchart LR
    TA["Server / TA<br/>ABE authority"] -->|"issues from attributes"| UK["Data User<br/>ABE user key"]

    APK["ABE public key"] --> ENC["CP-ABE encrypt"]
    POLICY["Access policy"] --> ENC
    DATA["Plaintext"] --> ENC
    ENC --> CT["Ciphertext"]

    OSK["Data Owner<br/>signing private key"] --> SIGN["Detached sign"]
    DATA --> SIGN
    SIGN --> SIG["Signature"]

    CT --> DEC["ABE decrypt"]
    UK --> DEC
    DEC --> REC["Recovered plaintext"]

    REC --> VERIFY["Verify"]
    SIG --> VERIFY
    OPK["Trusted Owner<br/>signing public key"] --> VERIFY
    VERIFY --> OK["Authentic plaintext"]
```

CP-ABE answers **who is allowed to decrypt**. The signature answers **who signed
the recovered data**. They solve different problems.

## Production notes

- Keep the ABE authority private material only on the TA.
- Deliver ABE user keys through an authenticated, protected channel.
- Generate and retain the Data Owner signing private key on the owner's device or another signer controlled by the owner.
- Enroll or pin the Data Owner signing public key before trusting signatures.
- If the same signing identity must survive restarts, persist the signer using the SDK key-export/profile facilities and protect the resulting private material.
- Store or transport the ciphertext and detached signature with enough metadata to identify the signing algorithm and trusted signer.
- Verify the exact decrypted bytes. Any content change makes detached signature verification fail.

Continue with the [Python SDK](python/README.md),
[Authority and keys](../sdk/guides/authority-and-keys.md), and
[Sign and verify](../sdk/guides/sign-and-verify.md).
