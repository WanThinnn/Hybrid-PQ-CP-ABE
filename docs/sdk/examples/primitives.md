---
title: Cryptographic primitives
icon: lucide/blocks
---

# Cryptographic primitives

Use these when your protocol needs a primitive directly. They do not apply ABE
policies or produce embedded PDF signatures.

## AES-GCM

```python
import secrets
from pq_cp_abe import aes_gcm_generate_key, aes_gcm_encrypt, aes_gcm_decrypt

key = aes_gcm_generate_key(256)
iv = secrets.token_bytes(12)  # never reuse an IV under the same key
aad = b"tenant=finance;object=report-1"
ciphertext = aes_gcm_encrypt(key, iv, b"report", aad)
assert aes_gcm_decrypt(key, iv, ciphertext, aad) == b"report"
```

Store the IV and exact AAD with the record. AAD is authenticated, not encrypted.
The ABE APIs manage their own internal AES encryption; this does not add a new
required key to an ABE user profile.

## ML-KEM

```python
from pq_cp_abe import ml_kem_generate_keypair, ml_kem_encapsulate, ml_kem_decapsulate

keys = ml_kem_generate_keypair(parameter_set=768)
encapsulation = ml_kem_encapsulate(keys.public_key, parameter_set=768)
recovered = ml_kem_decapsulate(keys.secret_key, encapsulation.ciphertext, parameter_set=768)
assert recovered == encapsulation.shared_secret
```

ML-KEM has implicit rejection: decapsulation returning bytes is not a proof of
ciphertext authenticity. Complete your protocol with appropriate KDF/context and
authenticated encryption. Standalone sets are 512/768/1024; CoverCrypt remains 768.

## Raw ML-DSA

```python
from pq_cp_abe import ml_dsa_generate_keypair, ml_dsa_sign, ml_dsa_verify

keys = ml_dsa_generate_keypair(parameter_set=65)
signature = ml_dsa_sign(b"message", keys.secret_key, parameter_set=65)
assert ml_dsa_verify(b"message", signature, keys.public_key, parameter_set=65)
```

Primitive keys are raw bytes; authority setup's combined signing keys have a
Base64 layer. To import those into a `SignatureKey`, decode that layer first.
See [parameter contracts](../../native/parameters.md) and the
[Python](../../bindings/python/api.md)/[JS](../../bindings/wasm/api.md) class APIs.
