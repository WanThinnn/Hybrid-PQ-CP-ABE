---
title: Cryptographic primitives
icon: lucide/blocks
---

# Cryptographic primitives

Use these when your protocol needs a primitive directly. They do not apply ABE
policies or produce embedded PDF signatures.

## AES-GCM

```python
from pq_cp_abe import AesGcm

aes = AesGcm(256)
key, iv = aes.generate_key(), aes.generate_nonce()
aad = b"tenant=finance;object=report-1"
ciphertext = aes.encrypt(key, iv, b"report", aad)
assert aes.decrypt(key, iv, ciphertext, aad) == b"report"
```

Store the IV and exact AAD with the record. AAD is authenticated, not encrypted.
The ABE APIs manage their own internal AES encryption; this does not add a new
required key to an ABE user profile.

## ML-KEM

```python
from pq_cp_abe import MlKem

kem = MlKem(768)
keys = kem.generate_keypair()
encapsulation = kem.encapsulate(keys.public_key)
assert kem.decapsulate(keys.secret_key, encapsulation.ciphertext) == encapsulation.shared_secret
```

ML-KEM has implicit rejection: decapsulation returning bytes is not a proof of
ciphertext authenticity. Complete your protocol with appropriate KDF/context and
authenticated encryption. Standalone sets are 512/768/1024; CoverCrypt remains 768.

## Raw ML-DSA

```python
from pq_cp_abe import MlDsa

dsa = MlDsa(65)
keys = dsa.generate_keypair()
signature = dsa.sign(b"message", keys.secret_key)
assert dsa.verify(b"message", signature, keys.public_key)
```

Primitive keys are raw bytes; authority setup's combined signing keys have a
Base64 layer. To import those into a `SignatureKey`, decode that layer first.
See [parameter contracts](../reference/parameters-and-wire-format.md) and the
[Python](../../bindings/python/api.md)/[JS](../../bindings/wasm/api.md) class APIs.


## JavaScript / TypeScript equivalent

```js
import { AesGcm, MlKem, MlDsa } from '@wanthinnn/pq-cp-abe';
const aes = await AesGcm.create({ keySizeBits: 256 });
const key = aes.generateKey(), nonce = aes.generateNonce(), plaintext = new TextEncoder().encode('report');
const ciphertext = aes.encrypt({ key, nonce, plaintext });
console.assert(new TextDecoder().decode(aes.decrypt({ key, nonce, ciphertext })) === 'report');
const kem = await MlKem.create({ parameterSet: 768 });
const recipient = kem.generateKeypair(), encapsulation = kem.encapsulate({ publicKey: recipient.publicKey });
console.assert(Buffer.from(kem.decapsulate({ secretKey: recipient.secretKey, ciphertext: encapsulation.ciphertext }))
  .equals(Buffer.from(encapsulation.sharedSecret)));
const dsa = await MlDsa.create({ parameterSet: 65 });
const pair = dsa.generateKeypair(), signature = dsa.sign({ message: plaintext, secretKey: pair.secretKey });
console.assert(dsa.verify({ message: plaintext, signature, publicKey: pair.publicKey }));
```
