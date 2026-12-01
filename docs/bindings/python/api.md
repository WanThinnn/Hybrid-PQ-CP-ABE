---
title: Python API reference
description: Reference for PQ-CP-ABE Python classes, functional encryption APIs, key result types, exceptions and AES-GCM, ML-DSA and ML-KEM primitives.
icon: lucide/braces
---

# API reference

This is a curated reference to the **implemented API, including the 6.2 development additions**, not automatically generated from docstrings. For the original implementation see [`bindings/python/pq_cp_abe/`](../../../bindings/python/pq_cp_abe/) and [Python type annotations](../../../bindings/python/pq_cp_abe/api/functional.py).

## Imports and layout

For a complete workflow rather than individual signatures, follow the
[Python file-encryption tutorial](encrypt-files.md). To understand backend and
mode selection, use the [scheme comparison](../../architecture/scheme-comparison.md).

For new application code, start with the **class interface**: `PqCpAbe` for ABE
workflows, `SignatureKey` for standalone signatures, `UserProfile` for persisted
user credentials, and the primitive classes for raw AES-GCM/ML-DSA/ML-KEM. The
functional API remains public for compatibility and file-oriented/low-level use,
but tutorials and new examples use classes consistently.

~~~python
from pq_cp_abe import (
    PqCpAbe, BaseCPABE, AC17CPABE, TKN20CPABE, CoverCryptABE,
    Scheme, KemMode, MlDsaParameterSet, MlKemParameterSet,
    AesGcm, MlDsa, MlKem,
    AbeError, PolicyMismatchError, SignatureInvalidError,
)
~~~

- `pq_cp_abe.abe`: object wrappers for ABE backends.
- `pq_cp_abe.api.functional`: public functional/buffer + file API, re-exported at package root.
- `pq_cp_abe.primitives`: standalone AES-GCM, ML-DSA, ML-KEM objects.
- `pq_cp_abe.models`: enums and immutable typed result tuples.
- `pq_cp_abe.api.legacy` and package `call_*` functions: compatibility wrappers; prefer the modern layer for new code.
- `pq_cp_abe.native`: low-level `ctypes.CDLL`; only for integrations that intentionally manage C ABI parameters.

### Enumerations

| Name | Members |
| --- | --- |
| `Scheme` | `AC17`, `TKN20`, `COVERCRYPT` |
| `KemMode` | `CLASSIC`, `POST_QUANTUM`, `HYBRIDIZED` |
| `MlDsaParameterSet` | `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87` |
| `MlKemParameterSet` | `ML_KEM_512`, `ML_KEM_768`, `ML_KEM_1024` |

## Object interface

### `PqCpAbe`, `AC17CPABE`, `TKN20CPABE`, `CoverCryptABE`

~~~python
abe = PqCpAbe(
    scheme=Scheme.COVERCRYPT,
    config={"dimensions": [{"name": "team", "attributes": ["blue", "red"]}]},
    mode=KemMode.HYBRIDIZED,
)
~~~

For classical schemes, instantiate `AC17CPABE()`, `TKN20CPABE()`, or `PqCpAbe(scheme=Scheme.AC17)`. `config`, `mode` and `parameter_set` are meaningful only for CoverCrypt.

| Method | Inputs | Result |
| --- | --- | --- |
| `setup()` | none | `AuthorityKeys(public_key, master_secret_key)` |
| `keygen(master_secret_key, attributes)` | `bytes`, `str` | user secret key `bytes` |
| `generate_secret_key(...)` | alias for `keygen` | `bytes` |
| `encrypt(public_key, plaintext, policy, *, aes_key_bits=None)` | `bytes`, `bytes`, `str` | ciphertext `bytes` |
| `decrypt(secret_key, ciphertext)` | `bytes`, `bytes` | plaintext `bytes` |
| `setup_with_signing(*, ml_dsa_parameter_set=None)` | optional parameter set | `AuthoritySigningKeys`: authority + agency signing pair |
| `keygen_with_signing(master_secret_key, attributes, *, algorithm=87)` | attribute issuance + independent signing choice | Owned `UserSigningKeys`; use a context manager |
| `encrypt_and_sign_document(public_key, document, policy, *, signer, certificate, ...)` | caller-owned `SignatureKey`, pinned identity | Ciphertext using this object's scheme |
| `decrypt_and_verify_document(secret_key, ciphertext, *, expected_certificate, ...)` | expected leaf/revision/time | Verified signed document bytes |
| `encrypt_and_sign(public_key, signing_key, plaintext, policy, *, aes_key_bits=None, ml_dsa_parameter_set=None)` | signing key in combined format | signed ciphertext `bytes` |
| `decrypt_and_verify(secret_key, verification_key, ciphertext)` | keys in combined format | verified plaintext `bytes` |

`PqCpAbe.backend` identifies the selected scheme adapter; `scheme` is read-only.

`CoverCryptABE` additionally provides:

| Method | Behavior |
| --- | --- |
| `add_dimension(master_secret_key, dimension_json)` | Add a dimension JSON definition and return updated `AuthorityKeys` |
| `add_attribute(master_secret_key, dimension, attribute, *, after=None)` | Add one attribute and return updated `AuthorityKeys` |
| `mode` / `parameter_set` | Read configured KEM mode; this build's CoverCrypt KEM parameter set is ML-KEM-768 |

The attribute method uses the native environment mode for the newly added attribute; see [architecture notes](../../architecture/README.md). Persist **both** updated authority keys. Growth is not equivalent to revocation.

### Result types

| Type | Fields |
| --- | --- |
| `AuthorityKeys` | `public_key: bytes`, `master_secret_key: bytes` |
| `AuthoritySigningKeys` | above + server/agency `verification_key: bytes`, `signing_key: bytes` (Base64 buffers) |
| `UserSigningKeys` | `secret_key: bytes`, `signer: SignatureKey`; `public_key` exposes the user signing public key; `close()` / context manager owns the signer |
| `KeyPair` | `public_key: bytes`, `secret_key: bytes` |
| `KemEncapsulation` | `ciphertext: bytes`, `shared_secret: bytes` |

## Functional operations — compatibility/reference { #functional-operations }

Use this section when maintaining a functional integration or when a file helper
has no class equivalent. For new in-memory application workflows, prefer the
class interface above. Import via `from pq_cp_abe import setup, encrypt, ...` or
`from pq_cp_abe.api import functional as api`.

**In-memory ABE**

| Function | Key arguments | Return |
| --- | --- | --- |
| `setup(*, scheme=Scheme.COVERCRYPT)` | scheme | `AuthorityKeys` |
| `covercrypt_setup(config_json, *, mode=KemMode.HYBRIDIZED)` | JSON string | `AuthorityKeys` |
| `setup_with_signing(*, scheme=..., ml_dsa_parameter_set=None)` | scheme, signing set | `AuthoritySigningKeys` |
| `generate_secret_key(master_secret_key, attributes, *, scheme=...)` | `bytes`, `str` | `bytes` |
| `encrypt(public_key, plaintext, policy, *, scheme=..., aes_key_bits=None)` | key/bytes/policy | `bytes` |
| `decrypt(secret_key, ciphertext)` | key/ciphertext | `bytes` |
| `encrypt_and_sign(public_key, signing_key, plaintext, policy, *, scheme=..., aes_key_bits=None, ml_dsa_parameter_set=None)` | signing key and policy | `bytes` |
| `decrypt_and_verify(secret_key, verification_key, ciphertext)` | verification key | `bytes` |
| `covercrypt_add_dimension_with_mode(master_secret_key, dimension_json, *, mode=...)` | authority + JSON | `AuthorityKeys` |
| `covercrypt_ml_kem_parameter_set()` | none | `MlKemParameterSet.ML_KEM_768` |

Plain `setup(scheme=Scheme.COVERCRYPT)` reads the native environment configuration; use `covercrypt_setup(config_json, mode=...)` to supply explicit JSON without mutating the environment.

**Native file operations**

| Function | Key arguments | Return |
| --- | --- | --- |
| `setup_files(output_path, *, scheme=...)` | directory or prefix | `None` |
| `setup_files_with_signing(output_path, *, scheme=..., ml_dsa_parameter_set=None, legacy_key_names=True)` | output naming | `None` |
| `generate_secret_key_file(master_secret_key_path, attributes, output_path, *, scheme=...)` | input/output paths | `None` |
| `encrypt_file(public_key_path, plaintext_path, policy, output_path, *, scheme=..., aes_key_bits=None)` | file paths | `None` |
| `decrypt_file(secret_key_path, ciphertext_path, output_path)` | file paths | `None` |
| `encrypt_and_sign_file(public_key_path, signing_key_path, plaintext_path, policy, output_path, *, scheme=..., aes_key_bits=None, ml_dsa_parameter_set=None)` | paths | `None` |
| `decrypt_and_verify_file(secret_key_path, verification_key_path, ciphertext_path, output_path)` | paths | `None` |

File functions use **real OS paths**, unlike WASM file APIs. For naming and CLI examples, see [Python CLI](cli.md).

## Standalone cryptographic primitives

These APIs use **raw keys** and are distinct from the combined ABE signing-key representation.

| Object | Constructor | Methods |
| --- | --- | --- |
| `AesGcm` | `AesGcm(key_size_bits=256)` | `generate_key()`, `generate_nonce()`, `encrypt(key, nonce, plaintext, aad=b"")`, `decrypt(...)` |
| `MlDsa` | `MlDsa(parameter_set=MlDsaParameterSet.ML_DSA_87)` | `generate_keypair()`, `get_sizes()`, `sign(message, secret_key)`, `verify(message, signature, public_key)` |
| `MlKem` | `MlKem(parameter_set=MlKemParameterSet.ML_KEM_768)` | `generate_keypair()`, `get_sizes()`, `encapsulate(public_key)`, `decapsulate(secret_key, ciphertext)` |

~~~python
from pq_cp_abe import AesGcm, MlDsa, MlKem

aes = AesGcm(256)
key, nonce = aes.generate_key(), aes.generate_nonce()
ciphertext = aes.encrypt(key, nonce, b"record", aad=b"context")
assert aes.decrypt(key, nonce, ciphertext, aad=b"context") == b"record"

signer = MlDsa()
pair = signer.generate_keypair()
signature = signer.sign(b"record", pair.secret_key)
assert signer.verify(b"record", signature, pair.public_key)

kem = MlKem()
recipient = kem.generate_keypair()
enc = kem.encapsulate(recipient.public_key)
assert kem.decapsulate(recipient.secret_key, enc.ciphertext) == enc.shared_secret
~~~

For AES-GCM, never reuse the same nonce with a key. ML-KEM decapsulation alone does **not** authenticate the sender or ciphertext.

Functional equivalents: `aes_gcm_generate_key/encrypt/decrypt`, `ml_dsa_generate_keypair/get_sizes/sign/verify`, `ml_kem_generate_keypair/get_sizes/encapsulate/decapsulate`. Function arguments are documented in [`functional.py`](../../../bindings/python/pq_cp_abe/api/functional.py).

## Errors and compatibility

- Modern native failures raise `AbeError(code, operation)`; `PolicyMismatchError` and `SignatureInvalidError` specialize native error codes -3 and -9.
- Bad Python arguments can raise `TypeError` or `ValueError`; an unsupported modern native export can raise `NotImplementedError` when loading older binaries.
- A standalone `MlDsa.verify` returns `False` for an invalid signature rather than returning plaintext.
- Explicit AES/signing parameters change the hybrid wire format to V3; decryption detects ciphertext parameters automatically. See [native parameters](../../native/parameters.md).
- Legacy `call_*` names remain available. They retain historical return-code/data semantics and are not interchangeable with the typed modern errors.

## Signature and document API

Import `SignatureKey`, `SignatureAlgorithm`, `DocumentFormat`, `UserProfile` and
the verification/document functions from `pq_cp_abe`. These require a matching
6.2 native library. From a development checkout, `HCPABE_NATIVE_LIBRARY` can pin
its absolute path; an invalid explicit override fails rather than silently
loading a different DLL. Older libraries can still serve their existing APIs.

| Family | Contract |
| --- | --- |
| `SignatureKey.generate`, `from_ml_dsa`, `from_encoded` | Own a signing handle; use a context manager or `close()` |
| `public_key`, `algorithm`, `export` | Raw public key/selector; 6.2.1-beta source builds export DER PKCS#8, while public 6.2.0 uses SDK expanded keys |
| `signer.sign`, `SignatureKey.verify` | Detached signature with explicit context; invalid signature returns false |
| `csr`, `verify_csr`, `issue_certificate` | DER PKCS#10/X.509; caller handles enrollment and trust |
| `sign_document`, `verify_document`, `document_certificate` | Explicit document adapter, currently PDF; extraction is not trust |
| `abe.encrypt_and_sign_document`, `abe.decrypt_and_verify_document` | Sign/embed, V3 ABE encrypt; return verified signed document |
| `abe.countersign_document` | Trusted-server decrypt/verify/append/re-encrypt |
| `sign_ciphertext`, `verify_ciphertext` | Untrusted-server outer envelope with exact expected metadata |
| `update_detached`, `update_legacy_ciphertext` | Verify old data, then create a new embedded signature |
| `UserProfile` | Separate ABE and user signing keys; native protected directory |

**6.2.1-beta — source build only:** `export_pkcs8` / `from_pkcs8` exchange DER
keys with optional password encryption; `export_pkcs12` / `from_pkcs12` exchange
one identity and additional certificates. `from_pkcs12` returns `Pkcs12Identity`
with `key`, `certificate`, `certificates`, `close()` and a context manager.
`check_certificate_crl` and `verify_certificate_chain_with_crls` return
`RevocationStatus.UNKNOWN`, `.GOOD` or `.REVOKED`; errors raise exceptions.

`export_pkcs12(..., mac_iterations=600000)` uses RFC 9879 PBMAC1 with
PBKDF2-HMAC-SHA256 and HMAC-SHA256. Private-key PBES2 parameters are unchanged.
Public SDK 6.2.0 does not include these additions. See
[key exchange and offline CRLs](../../post-quantum-digital-signature/offline-pki.md).

Certificates are DER bytes; times are Unix seconds. `index=0` selects the first
signature; `require_current_revision=True` requires final revision coverage.
`chain` is a sequence of DER certificates; chain verification uses explicit
ordered intermediates and anchor, with no general path discovery/revocation.

See [PDF signing](../../post-quantum-digital-signature/README.md),
[PDF workflow guide](../../post-quantum-digital-signature/README.md) and
[errors](../../sdk/reference/errors.md). File document operations refuse overwrite.

### Functional equivalent and low-level key/profile call signatures { #complete-signatureprofile-call-signatures }

The following inventory is extracted from the implementation for this docs
update. Leading `cls`/`self` is omitted; properties are listed without a call.
Helper/private methods are intentionally excluded.

```python
verify_signature(message, signature, public_key, algorithm, *, context=b'')
```

```python
verify_csr(csr, expected_public_key, algorithm)
```

```python
verify_pdf(pdf, expected_certificate, *, index=0, at=None, require_current_revision=True)
```

```python
verify_document(document, expected_certificate, *, format=DocumentFormat.PDF, index=0, at=None, require_current_revision=True)
```

```python
pdf_certificate(pdf, *, index=0)
```

```python
document_certificate(document, *, format=DocumentFormat.PDF, index=0)
```

```python
verify_certificate_chain(leaf, anchor, *, intermediates=(), at=None)
check_certificate_crl(certificate, issuer, crl, *, at=None)
verify_certificate_chain_with_crls(leaf, anchor, *, crls, intermediates=(), at=None)
```

```python
verify_ciphertext(envelope, server_public_key, algorithm, *, expected_metadata=b'')
```

```python
decrypt_pdf(abe_user_key, ciphertext, expected_certificate, *, index=0, at=None, require_current_revision=True)
```

```python
decrypt_and_verify_document(abe_user_key, ciphertext, expected_certificate, *, format=DocumentFormat.PDF, index=0, at=None, require_current_revision=True)
```

```python
decrypt_and_verify_document_file(private_key_file, certificate_file, ciphertext_file, output_file, *, format=DocumentFormat.PDF, index=0, at=None, require_current_revision=True)
```

#### SignatureKey

```python
SignatureKey.generate(algorithm=SignatureAlgorithm.ML_DSA_87)
SignatureKey.from_ml_dsa(public_key, secret_key, parameter_set=87)
SignatureKey.from_encoded(encoded)
SignatureKey.export()
SignatureKey.export_pkcs8(*, password=None)
SignatureKey.from_pkcs8(encoded, *, password=b'')
SignatureKey.export_pkcs12(certificate, *, password, certificates=(), mac_iterations=600000)
SignatureKey.from_pkcs12(encoded, *, password)
SignatureKey.sign(message, *, context=b'')
SignatureKey.csr(subject)
SignatureKey.issue_certificate(subject, *, not_before, not_after, is_ca=False, subject_public_key=None, subject_algorithm=None, issuer_certificate=None)
SignatureKey.sign_pdf(pdf, certificate, *, chain=())
SignatureKey.sign_document(document, certificate, *, format=DocumentFormat.PDF, chain=())
SignatureKey.encrypt_and_sign_document(document, certificate, abe_public_key, policy, *, format=DocumentFormat.PDF, chain=(), scheme=Scheme.AC17, aes_key_bits=256)
SignatureKey.encrypt_and_sign_file(public_key_file, certificate_file, document_file, policy, output_file, *, format=DocumentFormat.PDF, scheme=Scheme.AC17, aes_key_bits=256)
SignatureKey.sign_ciphertext(ciphertext, *, metadata=b'')
SignatureKey.countersign_document(ciphertext, user_certificate, server_certificate, abe_user_key, abe_public_key, policy, *, format=DocumentFormat.PDF, chain=(), scheme=Scheme.AC17, aes_key_bits=256, at=None)
SignatureKey.update_detached(document, old_signature, old_public_key, old_algorithm, new_certificate, *, format=DocumentFormat.PDF, old_context=b'')
SignatureKey.update_legacy_ciphertext(ciphertext, abe_user_key, old_verification_key, new_certificate, *, format=DocumentFormat.PDF)
SignatureKey.update_legacy_file(certificate_file, abe_private_key_file, old_verify_key_file, ciphertext_file, output_file, *, format=DocumentFormat.PDF)
SignatureKey.close()
```

#### UserProfile

```python
UserProfile.__init__(directory)
UserProfile.create(directory, abe_user_key: bytes, algorithm=SignatureAlgorithm.ML_DSA_87)
UserProfile.public_key
UserProfile.algorithm
UserProfile.sign(message: bytes, *, context: bytes=b'')
UserProfile.decrypt(ciphertext: bytes)
UserProfile.decrypt_and_verify(ciphertext: bytes, server_public_key: bytes)
UserProfile.certificate(subject, *, not_before, not_after, is_ca=False)
UserProfile.csr(subject)
UserProfile.sign_pdf(pdf, certificate, *, chain=())
UserProfile.sign_document(document, certificate, *, format=DocumentFormat.PDF, chain=())
UserProfile.encrypt_and_sign_document(document, certificate, abe_public_key, policy, *, format=DocumentFormat.PDF, chain=(), scheme=0, aes_key_bits=256)
UserProfile.decrypt_pdf(ciphertext, expected_certificate, *, index=0, at=None, require_current_revision=True)
UserProfile.decrypt_and_verify_document(ciphertext, expected_certificate, *, format=DocumentFormat.PDF, index=0, at=None, require_current_revision=True)
UserProfile.close()
```

## Object workflow additions

Native-backed `keygen_with_signing` and client `create_user_keys` now require
the new exports described in [user key provisioning](../../sdk/guides/user-key-provisioning.md).
`UserSigningKeys.from_user_key(user_key, *, algorithm=87)` is the standalone
client class factory; it requires neither a facade nor authority secrets.
These calls require a matching 6.2 native library; older native artifacts do not
expose the corresponding user-key exports.

Main guides use objects: `PqCpAbe` owns scheme/configuration, `SignatureKey` owns
signing, and `UserProfile` owns persistent user credentials. Functional APIs and
the older key-level combined methods remain compatible; new combined ABE code
should use the scheme object rather than passing a scheme into the signer.

| Python object method | Result / contract |
| --- | --- |
| `keygen_with_signing(master_secret_key, attributes, *, algorithm=87)` | `UserSigningKeys(secret_key, signer)`; unique user signing pair, independent of server keys |
| `encrypt_and_sign_document(public_key, document, policy, *, signer, certificate, format=DocumentFormat.PDF, chain=(), aes_key_bits=256)` | Signed PDF inside ABE ciphertext, using the object's scheme |
| `decrypt_and_verify_document(secret_key, ciphertext, *, expected_certificate, format=DocumentFormat.PDF, index=0, at=None, require_current_revision=True)` | Verified signed document bytes |
| `countersign_document(public_key, secret_key, ciphertext, policy, *, signer, user_certificate, server_certificate, format=DocumentFormat.PDF, chain=(), aes_key_bits=256, at=None)` | Trusted agency signature appended, then re-encrypted |
| `update_legacy_ciphertext(ciphertext, secret_key, old_verification_key, *, signer, certificate, format=DocumentFormat.PDF)` | Old payload verified and newly signed document returned |
| `encrypt_and_sign_document_file(public_key_file, document_file, policy, output_file, *, signer, certificate_file, format=DocumentFormat.PDF, aes_key_bits=256)` | Native file contract; refuses overwrite |
| `decrypt_and_verify_document_file(private_key_file, ciphertext_file, output_file, *, certificate_file, format=DocumentFormat.PDF, index=0, at=None, require_current_revision=True)` | Verified file output; refuses overwrite |

These methods are inherited by the concrete scheme classes too. They borrow
the caller's signer and never close it. Use `with abe.keygen_with_signing(...)`
or close the returned `UserSigningKeys` explicitly. `signer.export()` persists
the SDK signing secret when needed. `SignatureKey.verify`, `verify_document`,
`verify_pdf`, `document_certificate`, `pdf_certificate`, `verify_csr`,
`verify_certificate_chain` and `verify_ciphertext` are static public-key-only
operations; no private key needs to be generated to verify.

Implementation modules are grouped under `signatures/`, `user_profile/`,
`_native/`, `cli/` and `selftest/`; root imports remain unchanged. Source-tree
development imports honor `VERSION_FILE`; installed wheels use package metadata.
