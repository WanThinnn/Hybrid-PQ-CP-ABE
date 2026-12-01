---
title: Signature algorithms and keys
icon: lucide/fingerprint
---

# Signature algorithms and keys

These algorithms are shared by detached signatures and the PDF/CMS workflow.
For class-based signing of arbitrary bytes or files, start with
[Sign and verify](../sdk/guides/sign-and-verify.md); for embedded signatures, see
the [Post-Quantum PDF Signing guide](README.md).

The native module in `src/security/keys/composite-sign.cpp` supports seven
explicit algorithm selectors. No automatic fallback or downgrade is performed.

| Mode | Algorithm | Selector | Backend |
| --- | --- | --- | --- |
| PQC-only | ML-DSA-44 | 44 | liboqs |
| PQC-only | ML-DSA-65 | 65 | liboqs |
| PQC-only | ML-DSA-87 | 87 | liboqs |
| Composite hybrid | ML-DSA-44 + Ed25519 | 0 | liboqs + Crypto++ |
| Composite hybrid | ML-DSA-65 + Ed25519 | 1 | liboqs + Crypto++ |
| Composite hybrid | ML-DSA-87 + Ed448 | 2 | liboqs + CIRCL |
| Composite hybrid | ML-DSA-87 + ECDSA P-384 | 3 | liboqs + Crypto++ |

Use the named constants in `crypto-params.h`, rather than numeric literals.
CIRCL's Ed448 implementation is reused through the existing Go C ABI/runtime
in `bindings/ffi/circl`; no second Go runtime, OpenSSL or Rust signing
backend is added. Those functions have CIRCL_Ed448 names and do not use ABE.

## Public headers

All paths below are relative to `include/hybrid_pq_cp_abe/`.

| Header | Responsibility |
| --- | --- |
| hybrid-pq-cp-abe.h | ABE setup, key issuance, encryption, decryption and ABE configuration APIs |
| crypto-params.h | Parameter enums and constants only |
| ml-dsa.h | Raw ML-DSA APIs, including legacy ML-DSA-87 |
| ml-kem.h | Raw ML-KEM APIs |
| aes-gcm.h | AES key generation and AEAD APIs |
| composite-signature.h | Composite APIs and the seven-option signature selector |
| api.h | ABI/export macros, error codes, version and buffer ownership utilities |

Each primitive header works independently in C and C++. The ABE header includes
the primitive headers for source compatibility with existing consumers.
There is no separate digital-signature.h header.

## Signature APIs

`composite-signature.h` declares:

- `digital_signature_generate_keypair`, `digital_signature_sign` and
  `digital_signature_verify` select any of the seven algorithms above.
- `digital_signature_key_free` releases a process-local signature key handle.
- The `composite_signature_*` functions select only the four hybrids and
  additionally provide SignPreHashed/VerifyPreHashed.

PQC-only signs the original message using pure ML-DSA and the supplied context
(0 to 255 bytes). It does not apply the Composite prefix, label or prehash.
The existing raw ML-DSA APIs remain compatible for an empty context.

Composite signing implements the RFC 10073 message representative and passes
the per-algorithm label as the ML-DSA component context. It uses pure Ed25519,
pure Ed448 with empty Ed448 context, or ECDSA P-384 with SHA-384 internally.
The Composite prehash is SHA-512, except Ed448 uses SHAKE256 with exactly
64 output bytes. Both component signatures must verify.

Public keys are the ML-DSA public key followed by the traditional public key.
The latter is 32-byte Ed25519, 57-byte Ed448, or the 97-byte uncompressed
P-384 point starting with 0x04. Signatures concatenate the ML-DSA signature
with the traditional signature. ECDSA uses canonical DER Ecdsa-Sig-Value,
not the Crypto++ P1363 representation. Its encoded signature length varies.

### CMS input

For Composite CMS (RFC 10082), sign the DER SignedAttrs message with an empty
application context, or pass its required 64-byte digest to the Composite
prehashed API. The prehashed API does not hash again.

For PQC-only CMS (RFC 9882), sign the **DER SignedAttrs bytes** with pure ML-DSA
and an empty context. Do not substitute the PDF digest or SignedAttrs digest
for that message. Composite prehashed functions reject PQC-only key handles.

## Ownership and private keys

Inputs remain alive throughout each call. Output locations must be distinct,
initially NULL/0 and must not alias input memory. Release byte outputs with
`freeBuffer`. A key handle has one owner: free it once, do not copy it or
use it after free, and do not free it during another call.

Private-key handles have process-local ownership. Persist them with
`digital_signature_export_key` / `digital_signature_import_key` (Python
`SignatureKey.export` / `from_encoded`, JS `exportKey` / `importKey`), or use
[user profiles](user-profiles.md). **6.2.1-beta source builds** default to
unencrypted DER PKCS#8; public 6.2.0 uses legacy `HCPASK01` expanded keys. Protect exported
bytes as secrets. No additional wrapping key is generated.
RFC 10073 private-key serialization requires the original 32-byte ML-DSA seed.
6.2.1-beta retains it for new keys; a CIRCL bridge handles seed expansion/public
derivation while signing and verification remain in liboqs. Seedless legacy
composites remain usable but cannot be exported as standard private keys.
See [key exchange and offline CRLs](offline-pki.md). No global RNG is replaced.
Expanded ML-DSA buffers are securely erased on free; Crypto++ secblocks
manage the traditional secrets, and the Ed448 Go bridge clears its expanded
private-key buffers after calls.

## Integration status

The native cryptographic layer is now integrated with the Rust PDF/CMS FFI and
the SDK document workflows. PDF/CMS support covers all seven signature selectors:
three standalone ML-DSA variants and four Composite ML-DSA combinations.

The integration includes native C++ orchestration, CSR/X.509 plumbing, embedded
PDF signing and verification, user-profile document workflows, ABE
sign-then-encrypt/decrypt-then-verify, trusted-server countersigning, untrusted
ciphertext-envelope signing, Python bindings, and WASM/Node bindings.

External CA-issued certificates are supported: the tested ML-DSA-87 flow uses an
OpenSSL-issued leaf certificate under a three-level Root → Intermediate → Leaf
chain. A valid cryptographic signature still does not by itself imply trusted
X.509 identity or PDF-reader interoperability; trust-path validation and reader
algorithm support remain separate concerns.

The existing legacy encrypt-and-sign/decrypt-and-verify ciphertext workflow
retains its behavior.

## Verification

Run `make test-composite` using the native toolchain (x64 Native Tools on
Windows). Tests load the actual native shared library and require only the
Python standard library. They cover all seven selectors, the four Composite
RFC vectors and the three standalone ML-DSA debug vectors published in
[RFC 10073 Appendix E](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E),
empty/nonempty contexts, fresh keys, prehashed boundaries, malformed ECDSA
DER/public points, and tampering with either signature component.

The fixture contains public test data only and needs no network access.
The standalone vectors independently validate pure ML-DSA operation; CMS
encoding itself requires separate RFC 9882 integration tests.

Current checks passed on the Windows SDK DLL, full Linux native build/runtime
tests, and the Emscripten/Go js-WASM runtime. The broader signature acceptance
suite covers all seven selectors, published vectors, fresh keys, component
tampering, PDF/CMS signing, ABE document workflows, user profiles and server
trust modes. The WASM runtime uses the SDK's 8 MiB stack.

Windows, Linux and WASM therefore have real build/runtime coverage for the
signature integration. macOS native full build/runtime acceptance remains a
separate release-hardening item.

References: [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html),
[RFC 10082](https://www.rfc-editor.org/rfc/rfc10082.html),
[RFC 9882](https://www.rfc-editor.org/rfc/rfc9882.html).
