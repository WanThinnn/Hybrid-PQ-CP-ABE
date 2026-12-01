---
title: JavaScript and WebAssembly SDK
description: Run ciphertext-policy attribute-based encryption in Node.js and browsers using WebAssembly, with TypeScript APIs and CoverCrypt post-quantum modes.
icon: lucide/cpu
---

# JavaScript / WebAssembly SDK

The `@wanthinnn/pq-cp-abe` npm package executes the project's cryptographic code through **WebAssembly**, not a native Node.js `.node` addon. It supports Node.js and modern browsers. C++/Rust/Crypto++/liboqs run in an Emscripten module, while CIRCL/TKN20 uses a separate Go `js/wasm` runtime.

This **JavaScript CP-ABE SDK** supports attribute-policy encryption and
decryption for browser and Node.js applications. CoverCrypt's hybridized and
post-quantum modes provide the ML-KEM-based key-protection path; AC17 (FAME) and TKN20
are classical alternatives. The API includes TypeScript declarations and
optional ML-DSA signing.

## Documentation

- [Attribute-based file encryption](encrypt-files.md): a complete Node.js example and browser file-handling notes.
- [Compare AC17 (FAME), TKN20 and CoverCrypt](../../architecture/scheme-comparison.md): select the backend and KEM mode.
- [Build from source](build.md) — Emscripten, Rust and Go toolchains, commands and deployment artifacts.
- [API reference](api.md) — objects, functional methods, enums, primitives, return values, errors.
- [CLI and build guide](cli.md) — host files, signed workflows, source builds and publishing.
- [Architecture and schemes](../../architecture/README.md) · [Native parameters and wire format](../../native/parameters.md).
- [WASM toolchain instructions](../../../bindings/wasm/README.md).

## Installation

~~~sh
npm install @wanthinnn/pq-cp-abe
~~~

Node.js 18+ is declared in the package manifest. For browsers, use HTTP(S) hosting and ensure the JS module and both WASM assets can be loaded by the bundler/server.

## Initialize the object API

~~~js
import { PqCpAbe, KemMode } from '@wanthinnn/pq-cp-abe';

const abe = await PqCpAbe.create({
  config: {
    dimensions: [
      { name: 'department', attributes: ['finance', 'engineering'] },
    ],
  },
  mode: KemMode.HYBRIDIZED,
});
console.log(abe.scheme);
~~~

`PqCpAbe.create` asynchronously initializes the WASM runtimes. After initialization, cryptographic methods are synchronous; expensive operations can block the browser main thread. Use a Web Worker when appropriate.

### Working with CP-ABE keys and policies

Use `setup()` to create the authority, `keygen({masterSecretKey, attributes})` to issue a user key, `encrypt({publicKey, plaintext, policy})` to protect a `Uint8Array` and `decrypt({secretKey, ciphertext})` to recover it.

For a runnable complete example, see the [npm quick-start README](../../../bindings/npm/README.md). Keys and ciphertexts are scheme-specific; decryption detects the ciphertext scheme.

### Optional ML-DSA signing

Use `setupWithSigning({mlDsaParameterSet})` to generate additional ML-DSA signing/verification material, `encryptAndSign` to sign during encryption, and `decryptAndVerify` to validate before returning plaintext. Together these are the **authority/server signed-payload workflow**: a service or agency signs under its own identity while encrypting for ABE recipients. They are not the default choice for a Data Owner that should control its own signing identity. **Signing-key setup does not sign the ABE public/master keys.**

For user signing, `abe.keygenWithSigning({masterSecretKey, attributes, algorithm})`
returns a distinct signer and ABE user key. Pass the signer into
`abe.encryptAndSignDocument`; `abe.decryptAndVerifyDocument` returns the signed PDF.
Use `SignatureKey` independently for signing-only work, or `UserProfile` for
persisted credentials. The setup signing secret remains with the server.
See [PDF signing](../../post-quantum-digital-signature/README.md).

### Functional equivalent

The package retains `instance.api` and standalone factories for compatibility.
See the [functional API reference](api.md#exports-and-factories); main examples
use the class interface.

- All binary inputs/outputs in modern JavaScript methods use `Uint8Array`. The published package includes `loader.d.mts` for TypeScript.
- Errors from native calls become `AbeError` or a subclass, such as `PolicyMismatchError` and `SignatureInvalidError`. Incorrect JS inputs can raise `TypeError` or `RangeError`.

## Virtual filesystem versus host filesystem

The JavaScript methods `setupFiles`, `generateSecretKeyFile`, `encryptFile` and `decryptFile` operate on the **Emscripten in-memory filesystem**, not host OS paths:

~~~js
abe.native.FS.writeFile('/message.txt', new TextEncoder().encode('hello'));
const bytes = abe.native.FS.readFile('/message.txt');
console.log(bytes.length);
~~~

The npm command-line launcher uses Node.js to explicitly bridge files on the real host filesystem. See the [CLI guide](cli.md).

## Browser example — sign a PDF locally

Serve the matching WASM distribution over HTTP(S), preserving the relative
module, WASM and Go runtime assets. This example uses the distribution's
`/lib/wasm/loader.mjs`; it does not require a bare npm import in the browser.

```html
<input id="pdf" type="file" accept="application/pdf">
<button id="sign" disabled>Sign PDF locally</button>
<a id="download" hidden>Download signed PDF</a>

<script type="module">
import {
  SignatureKey,
  SignatureAlgorithm,
} from '/lib/wasm/loader.mjs';

const key = await SignatureKey.create({
  algorithm: SignatureAlgorithm.ML_DSA_87,
});

const now = Math.floor(Date.now() / 1000);
const certificate = key.issueCertificate({
  subject: 'CN=Local demo',
  notBefore: now - 60,
  notAfter: now + 3600,
});

const input = document.querySelector('#pdf');
const button = document.querySelector('#sign');
const link = document.querySelector('#download');
let url;

button.disabled = false;

button.onclick = async () => {
  if (!input.files[0]) return;

  const pdf = new Uint8Array(await input.files[0].arrayBuffer());
  const signed = key.signDocument(pdf, certificate);

  key.verifyDocument({
    document: signed,
    expectedCertificate: certificate,
  });

  if (url) URL.revokeObjectURL(url);
  url = URL.createObjectURL(
    new Blob([signed], { type: 'application/pdf' })
  );

  link.href = url;
  link.download = 'signed.pdf';
  link.hidden = false;
};

window.addEventListener('pagehide', () => {
  key.close();
  if (url) URL.revokeObjectURL(url);
}, { once: true });
</script>
```

This demo creates a new signing identity on every load and pins its own
certificate. A real application must handle enrollment and protected persistence
explicitly. A WASM profile lives in the selected runtime's virtual filesystem and
does not automatically survive a browser reload.

## Modes and defaults

| Parameter | Options | Default |
| --- | --- | --- |
| ABE | AC17 (FAME) / TKN20 / CoverCrypt | CoverCrypt |
| CoverCrypt KEM | `CLASSIC` / `POST_QUANTUM` / `HYBRIDIZED` | HYBRIDIZED |
| ML-KEM in CoverCrypt | 768 | Fixed 768 |
| Standalone ML-KEM | 512 / 768 / 1024 | 768 |
| AES-GCM | 128 / 192 / 256 bits | 256 |
| Optional ML-DSA | 44 / 65 / 87 | 87 |

AC17 (FAME)/TKN20 are **classical ABE**; optional ML-DSA does not make their key encapsulation post-quantum. CoverCrypt's quantum-resistant encapsulation depends on its KEM mode.

## Security and compatibility notes

- Combined authority signing keys are Base64-encoded **byte arrays**; standalone `MlDsa` keys are raw bytes. Do not mix key formats.
- `CoverCryptABE.addDimension` and `addAttribute` produce a new public/master key pair. Save both; extending an authority does not automatically revoke existing user rights.
- Avoid AES-GCM nonce reuse. Standalone ML-KEM decapsulation is not sender authentication.
- WASM isolates linear memory but is not a secure key vault against malicious code executing in the same application.
- Explicit `aesKeyBits` / `mlDsaParameterSet` select the newer V3 hybrid ciphertext format; consult [parameters](../../native/parameters.md) for compatibility with older releases.

## Full SDK and 6.2 document workflows

Use the [SDK overview](../../sdk/README.md) for the full feature map and guides.
The 6.2 [PDF signing guide](../../post-quantum-digital-signature/README.md)
explains embedded signatures, certificates, user profiles, both server trust
modes and legacy migration. The [CLI reference](../../sdk/reference/command-line.md)
lists every signature/document command. These additions require a matching 6.2
build; installing the latest stable package may still give the previous release.
