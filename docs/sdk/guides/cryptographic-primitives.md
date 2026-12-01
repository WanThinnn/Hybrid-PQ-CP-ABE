---
title: Cryptographic primitives
description: Use AES-GCM, ML-KEM and raw ML-DSA directly when building lower-level protocols.
icon: lucide/blocks
---

# Cryptographic primitives

Use these classes when your protocol needs a primitive directly. They do not
apply ABE policies, issue attribute keys, or create embedded PDF signatures.

## AES-GCM

```python
from pq_cp_abe import AesGcm

aes = AesGcm(256)
key = aes.generate_key()
iv = aes.generate_nonce()
aad = b"tenant=finance;object=report-1"

ciphertext = aes.encrypt(key, iv, b"report", aad)
assert aes.decrypt(key, iv, ciphertext, aad) == b"report"
```

Store the IV and exact AAD with the record. AAD is authenticated, not encrypted.
The ABE APIs manage their own AES layer; using `AesGcm` directly does not add
another required key to an ABE user profile.

## ML-KEM

```python
from pq_cp_abe import MlKem

kem = MlKem(768)
pair = kem.generate_keypair()
encapsulation = kem.encapsulate(pair.public_key)

shared = kem.decapsulate(
    pair.secret_key,
    encapsulation.ciphertext,
)
assert shared == encapsulation.shared_secret
```

ML-KEM decapsulation returning bytes is not sender authentication. Complete a
real protocol with an appropriate KDF/context and authenticated encryption.
Standalone ML-KEM supports 512/768/1024; CoverCrypt uses ML-KEM-768 internally.

## Raw ML-DSA

```python
from pq_cp_abe import MlDsa

dsa = MlDsa(65)
pair = dsa.generate_keypair()
signature = dsa.sign(b"message", pair.secret_key)

assert dsa.verify(
    b"message",
    signature,
    pair.public_key,
)
```

Primitive ML-DSA keys are raw bytes. They are different from the authority
signed-payload key material returned by `setup_with_signing()`.

For application signing, prefer [Sign and verify](sign-and-verify.md), which uses
`SignatureKey` and supports all seven standalone/composite algorithms.

## JavaScript / TypeScript

```js
import { AesGcm, MlKem, MlDsa } from '@wanthinnn/pq-cp-abe';

const aes = await AesGcm.create({ keySizeBits: 256 });
const aesKey = aes.generateKey();
const nonce = aes.generateNonce();
const plaintext = new TextEncoder().encode('report');
const ciphertext = aes.encrypt({ key: aesKey, nonce, plaintext });

console.assert(
  new TextDecoder().decode(
    aes.decrypt({ key: aesKey, nonce, ciphertext })
  ) === 'report'
);

const kem = await MlKem.create({ parameterSet: 768 });
const recipient = kem.generateKeypair();
const encapsulation = kem.encapsulate({
  publicKey: recipient.publicKey,
});
const shared = kem.decapsulate({
  secretKey: recipient.secretKey,
  ciphertext: encapsulation.ciphertext,
});

const dsa = await MlDsa.create({ parameterSet: 65 });
const signer = dsa.generateKeypair();
const signature = dsa.sign({
  message: plaintext,
  secretKey: signer.secretKey,
});
console.assert(dsa.verify({
  message: plaintext,
  signature,
  publicKey: signer.publicKey,
}));
```

See [Parameters and wire format](../reference/parameters-and-wire-format.md) for
parameter contracts and compatibility rules.
