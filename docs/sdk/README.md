---
title: SDK Documentation
description: Full SDK guides, examples and API reference for CP-ABE and post-quantum document signatures.
icon: lucide/library
---

# SDK Documentation

This is the complete SDK documentation hub: feature guides, runnable examples,
API references, command-line usage and integration contracts for C/C++, Python
and JavaScript/TypeScript. Use the sidebar to browse by task or language, or
start with the workflow cards below.

Build policy-controlled encryption, detached signatures and signed PDF workflows
with the native C/C++ library, Python bindings or JavaScript/TypeScript WASM API.
This section covers the 6.2 APIs and **6.2.1-beta source-only additions**.
The public **6.2.0 SDK does not include default PKCS#8 signing keys, PKCS#12
exchange or offline CRL validation**. Clone the updated source and build matching
native/WASM binaries and bindings with `VERSION_FILE=VERSION-DEV` to use them.
Stable download buttons and the site version badge continue to follow `VERSION`.
See [key exchange and offline CRLs](../post-quantum-digital-signature/offline-pki.md).

## Choose a workflow

Using an AI coding assistant? [Export the SDK usage skill](agent-kit.md) from
the Python/npm package or copy it from the downloaded SDK ZIP into your project.

<div class="grid cards" markdown>

- :lucide-key-round: **Manage an authority**

    Create ABE keys, issue attribute keys and update CoverCrypt dimensions.

    [Authority and keys](guides/authority-and-keys.md)

- :lucide-lock-keyhole: **Protect data by policy**

    Select AC17 (FAME), TKN20 or CoverCrypt, then encrypt buffers or files.

    [Encrypt and decrypt](guides/encrypt-and-decrypt.md)

- :lucide-file-check: **Authenticate bytes**

    Use ML-DSA or a composite signature, or preserve the existing signed-payload workflow.

    [Sign and verify](guides/sign-and-verify.md)

- :lucide-file-signature: **Embed signatures in PDFs**

    Sign, encrypt, verify, countersign and migrate legacy signed documents.

    [Post-Quantum PDF Signing](../post-quantum-digital-signature/README.md)

</div>

## Feature map

| Capability | C/C++ | Python | JavaScript / WASM |
| --- | --- | --- | --- |
| AC17 (FAME), TKN20 and CoverCrypt setup/keygen/encrypt/decrypt | Public C ABI | Functional + object API | Functional + object API |
| CoverCrypt classic, post-quantum, hybridized modes and authority growth | Yes | Yes | Yes |
| AES-GCM, ML-KEM and raw ML-DSA primitives | Dedicated headers | Functions + primitive classes | Functions + primitive classes |
| Existing signed ABE payloads | Buffer + file APIs | `encrypt_and_sign` | `encryptAndSign` |
| Per-user signing pair with attribute-key issuance | Compose native keygen + signing APIs | `abe.keygen_with_signing` | `abe.keygenWithSigning` |
| Seven signature algorithms and SDK key import/export | Opaque key handles | `SignatureKey` | `SignatureKey` |
| Embedded PDF/CMS and explicit certificate verification | Yes | Yes | Yes |
| CSR, certificate issuance and restricted ordered-chain checks | Yes | Yes | Yes |
| Local user profiles | Native filesystem | Native filesystem | WASM virtual filesystem |
| Trusted countersign / untrusted ciphertext signing | Yes | Yes | Yes |
| Detached/legacy ciphertext migration | Yes | Yes | Yes |
| File operations | Host filesystem | Host filesystem | Virtual filesystem; host I/O through Node/browser |
| Command line | Native executable | Python CLI | Node CLI |

PDF is the first document adapter. The document APIs accept an explicit format;
unsupported formats fail closed. DOCX/OOXML signing is not implemented.

## Guided workflows

The guides now keep explanation and runnable examples together instead of
splitting them across a separate Examples section. Start with
[Encrypt and decrypt](guides/encrypt-and-decrypt.md),
[Sign and verify](guides/sign-and-verify.md),
[Cryptographic primitives](guides/cryptographic-primitives.md), or
[Post-Quantum PDF Signing](../post-quantum-digital-signature/README.md).
Browser code lives in the JavaScript/WASM guide; profile, trusted-server,
untrusted-server, and migration examples live beside their corresponding PDF
workflow explanations.

## API reference

- [Python](../bindings/python/api.md)
- [JavaScript / TypeScript](../bindings/wasm/api.md)
- [C and C++](reference/c-and-cpp.md)
- [Command line](reference/command-line.md)
- [Errors and return codes](reference/errors.md)
- [Parameters and wire format](reference/parameters-and-wire-format.md)

For scheme security assumptions see [Architecture](../architecture/README.md).
For compilation and packaging see [Native Building](../native/build-from-source.md).

## Object workflow and key ownership

Main Python/JavaScript examples use `PqCpAbe` for ABE configuration and combined
document encryption, `SignatureKey` for independent signing, and `UserProfile`
for persisted user credentials. The authority pair from `setup_with_signing` /
`setupWithSigning` belongs to the server; each user gets a distinct pair through
`keygen_with_signing` / `keygenWithSigning`, or creates it locally in a profile.
Signing keys are independent of attributes; enrollment binds identity/rights.
For new binding integrations, this object/class style is the documented default.
Functional APIs remain available in the API reference for compatibility and
specialized file/low-level workflows, but they are not mixed into primary
tutorials unless a class equivalent does not exist.
