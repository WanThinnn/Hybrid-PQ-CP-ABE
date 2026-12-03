# PQ-CP-ABE for JavaScript and TypeScript

WebAssembly-based Ciphertext-Policy Attribute-Based Encryption SDK with post-quantum cryptography support for **Node.js and browsers**. It combines AC17 (FAME), TKN20, or CoverCrypt with AES-GCM and optional ML-DSA digital signatures. CoverCrypt supports ML-KEM-768 for key encapsulation; AC17 (FAME) and TKN20 remain classical ABE.

~~~sh
npm install @wanthinnn/pq-cp-abe
~~~

**Documentation:** [WASM SDK guide](https://wanthinnn.github.io/pq-cp-abe/bindings/wasm/) · [API reference](https://wanthinnn.github.io/pq-cp-abe/bindings/wasm/api/) · [CLI and build](https://wanthinnn.github.io/pq-cp-abe/bindings/wasm/cli/).

## AI coding assistant skill

```sh
npx @wanthinnn/pq-cp-abe agent-kit export ./my-project
```

This creates a version-matched `.agents/skills/pqabe-sdk-usage/` in the selected
project without initializing WASM. Existing skills are never overwritten and
installation does not modify agent settings. See the [agent kit guide](https://wanthinnn.github.io/pq-cp-abe/sdk/agent-kit/).

## Quick start

For a complete runnable workflow, follow [Attribute-based file encryption in JavaScript](https://wanthinnn.github.io/pq-cp-abe/bindings/wasm/encrypt-files/).
The [AC17 (FAME), TKN20 and CoverCrypt comparison](https://wanthinnn.github.io/pq-cp-abe/architecture/scheme-comparison/) explains backend and post-quantum mode selection.

Initialize the WASM runtime asynchronously; encryption and decryption methods run synchronously after initialization.

~~~js
import { PqCpAbe, KemMode } from '@wanthinnn/pq-cp-abe';

const abe = await PqCpAbe.create({
  config: { dimensions: [{ name: 'department', attributes: ['finance', 'it'] }] },
  mode: KemMode.HYBRIDIZED,
});

console.log(abe.api.getVersion());
~~~

`PqCpAbe` defaults to CoverCrypt. Its object API provides `setup()`, `keygen()`, `encrypt()` and `decrypt()`, plus agency signed-payload APIs. For user documents use `keygenWithSigning()`, `encryptAndSignDocument()` and `decryptAndVerifyDocument()` with an independent signer. Pass `scheme` to select AC17 (FAME) or TKN20. See the [API guide](https://wanthinnn.github.io/pq-cp-abe/bindings/wasm/api/) for complete methods and examples.

## SDK surface

| Export | Purpose |
| --- | --- |
| `PqCpAbe`, `AC17CPABE`, `TKN20CPABE`, `CoverCryptABE` | Typed object interface for ABE |
| `createHybridCpAbe()` / `createPqCpAbe()` | Functional API |
| `AesGcm`, `MlDsa`, `MlKem` | Standalone cryptographic primitives |
| `Scheme`, `KemMode`, `MlDsaParameterSet`, `MlKemParameterSet` | Algorithm/mode choices |
| Default export | Legacy raw Emscripten factory |

The modern API uses `Uint8Array` for binary data, ships TypeScript declarations and wraps native errors in `AbeError` subclasses. CoverCrypt supports `HYBRIDIZED`, `POST_QUANTUM` and `CLASSIC` KEM modes; its post-quantum component is ML-KEM-768. Standalone `MlKem` supports 512/768/1024. AES supports 128/192/256 bits, and ML-DSA supports 44/65/87.

## CLI

~~~sh
npx @wanthinnn/pq-cp-abe --help
npx @wanthinnn/pq-cp-abe --test
~~~

The CLI uses **host file paths**. JavaScript file APIs use the **WASM virtual filesystem** instead; see the [CLI and build guide](https://wanthinnn.github.io/pq-cp-abe/bindings/wasm/cli/).

For native build and architecture details, see [WASM toolchain](https://wanthinnn.github.io/pq-cp-abe/bindings/wasm/build/) and the [release workflow](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE/blob/main/.github/workflows/publish-npm.yml).

## Object workflow and key ownership

Main Python/JavaScript examples use `PqCpAbe` for ABE configuration and combined
document encryption, `SignatureKey` for independent signing, and `UserProfile`
for persisted user credentials. The authority pair from `setup_with_signing` /
`setupWithSigning` belongs to the server; each user gets a distinct pair through
`keygen_with_signing` / `keygenWithSigning`, or creates it locally in a profile.
Signing keys are independent of attributes; enrollment binds identity/rights.
Old functional APIs remain available in the API reference.
