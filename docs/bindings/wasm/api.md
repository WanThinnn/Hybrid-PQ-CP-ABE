---
title: JavaScript / WASM API reference
description: Reference for PQ-CP-ABE JavaScript classes, TypeScript types, functional APIs, cryptographic primitives and the WebAssembly virtual filesystem.
icon: lucide/braces
---

# API reference

This page describes the implemented public API in [`bindings/wasm/loader.d.mts`](../../../bindings/wasm/loader.d.mts), [`api/functional.mjs`](../../../bindings/wasm/api/functional.mjs), [`abe/`](../../../bindings/wasm/abe) and [`primitives/`](../../../bindings/wasm/primitives). Use the declaration file for fully typed field definitions.

## Exports and factories

Follow the [JavaScript file-encryption tutorial](encrypt-files.md) to use these
methods together in Node.js. For backend and mode selection, see the
[scheme comparison](../../architecture/scheme-comparison.md).

For new application code, use the **class interface**: `PqCpAbe` for ABE,
`SignatureKey` for independent signatures, `UserProfile` for persisted user
credentials, and the primitive classes for raw cryptographic operations. The
functional facade remains supported for compatibility and lower-level access;
tutorials and primary examples use classes.

~~~js
import {
  PqCpAbe, AC17CPABE, TKN20CPABE, CoverCryptABE,
  Scheme, KemMode, MlDsaParameterSet, MlKemParameterSet,
  AesGcm, MlDsa, MlKem,
} from '@wanthinnn/pq-cp-abe';
~~~

| Entry point | Returns | Behavior |
| --- | --- | --- |
| `await PqCpAbe.create(options)` | object facade | Loads WASM; CoverCrypt is default |
| `await AC17CPABE.create()` / `TKN20CPABE.create()` | scheme object | Classical ABE |
| `await CoverCryptABE.create({config, mode})` | scheme object | Configured CoverCrypt |
| `instance.api` | functional API | Uses the instance's WASM runtime |

The factories are asynchronous. All cryptographic object/functional methods are synchronous once initialized. You can reuse one initialized native module across multiple object constructors.

### Enums

| Name | Members |
| --- | --- |
| `Scheme` | `AC17=0`, `TKN20=1`, `COVERCRYPT=2` |
| `KemMode` | `CLASSIC=0`, `POST_QUANTUM=1`, `HYBRIDIZED=2` |
| `MlDsaParameterSet` | `ML_DSA_44=44`, `ML_DSA_65=65`, `ML_DSA_87=87` |
| `MlKemParameterSet` | `ML_KEM_512=512`, `ML_KEM_768=768`, `ML_KEM_1024=1024` |

## Object interface: `PqCpAbe` and scheme classes

~~~js
const authority = await PqCpAbe.create({
  config: { dimensions: [{ name: 'role', attributes: ['admin'] }] },
  mode: KemMode.HYBRIDIZED,
});
console.log(authority.scheme);
~~~

For AC17 (FAME) and TKN20 use `scheme: Scheme.AC17` or `Scheme.TKN20`, or construct `AC17CPABE` / `TKN20CPABE`. `config`/`mode`/`parameterSet` only apply to CoverCrypt.

| Method | Inputs | Return |
| --- | --- | --- |
| `setup()` | none | `{publicKey, masterSecretKey}` |
| `keygen({masterSecretKey, attributes})` | key `Uint8Array`, attribute `string` | user key `Uint8Array` |
| `generateSecretKey(options)` | alias of keygen | user key |
| `encrypt({publicKey, plaintext, policy, aesKeyBits?})` | key/data bytes + policy | ciphertext bytes |
| `decrypt({secretKey, ciphertext})` | bytes | plaintext bytes |
| `setupWithSigning({mlDsaParameterSet?})` | optional 44/65/87 | authority keys + agency signing pair |
| `keygenWithSigning({masterSecretKey, attributes, algorithm?})` | user attributes, one of seven signing choices | Owned `UserSigningKeys` |
| `encryptAndSignDocument({publicKey, document, policy, signer, certificate, ...})` | independent user signer | Signed document inside ABE ciphertext |
| `decryptAndVerifyDocument({secretKey, ciphertext, expectedCertificate, ...})` | pinned leaf/revision/time | Verified signed document |
| `encryptAndSign({publicKey, signingKey, plaintext, policy, aesKeyBits?, mlDsaParameterSet?})` | signing key in combined format | signed ciphertext |
| `decryptAndVerify({secretKey, verificationKey, ciphertext})` | user key and verification key | verified plaintext |

`PqCpAbe.backend` exposes the selected implementation; `scheme` is read-only. Decryption detects the ABE scheme from ciphertext; the keys must match the authority and scheme.

### CoverCrypt authority growth

`CoverCryptABE` exposes `addDimension({masterSecretKey, dimensionJson})` and `addAttribute({masterSecretKey, dimension, attribute, after?})`. Both return updated `{publicKey, masterSecretKey}`, which you must save. `addDimension` applies the instance mode; `addAttribute` currently uses the native environment mode `HCPABE_COVERCRYPT_MODE`. Extending an authority is **not** key revocation.

CoverCrypt uses ML-KEM-768 in its post-quantum component. It rejects other `parameterSet` values; the separate `MlKem` primitive supports more variants.

## Functional facade - compatibility/reference

Access the functional API through `instance.api` for existing integrations or
Emscripten-FS helpers without an object equivalent. New in-memory workflows
should prefer the classes above. Pass `scheme` to functional
methods that select a scheme.

| Method | Required fields (optional fields) | Return |
| --- | --- | --- |
| `setup` | (`scheme`) | authority keys |
| `covercryptSetup` | `configJson`, (`mode`) | authority keys |
| `setupWithSigning` | (`scheme`), (`mlDsaParameterSet`) | authority and signing keys |
| `generateSecretKey` | `masterSecretKey`, `attributes`, (`scheme`) | user key |
| `encrypt` | `publicKey`, `plaintext`, `policy`, (`scheme`), (`aesKeyBits`) | ciphertext |
| `decrypt` | `secretKey`, `ciphertext` | plaintext |
| `encryptAndSign` | `publicKey`, `signingKey`, `plaintext`, `policy`, optional scheme/parameters | signed ciphertext |
| `decryptAndVerify` | `secretKey`, `verificationKey`, `ciphertext` | verified plaintext |
| `covercryptAddDimension` | `masterSecretKey`, `dimensionJson`, (`mode`) | updated authority keys |
| `covercryptAddAttribute` | `masterSecretKey`, `dimension`, `attribute`, (`after`) | updated authority keys |
| `covercryptMlKemParameterSet` | none | 768 |
| `getVersion` | none | version string |

The functional facade is intentionally documented as a reference only; use the
object-interface example above for new application code.

### Virtual filesystem methods

File methods operate inside the **Emscripten FS**, not the real host filesystem:

- `setupFiles({outputPath, scheme?})`
- `setupFilesWithSigning({outputPath, scheme?, mlDsaParameterSet?, legacyKeyNames?})`
- `generateSecretKeyFile({masterSecretKeyPath, attributes, outputPath, scheme?})`
- `encryptFile({publicKeyPath, plaintextPath, policy, outputPath, scheme?, aesKeyBits?})`
- `decryptFile({secretKeyPath, ciphertextPath, outputPath})`
- `encryptAndSignFile({publicKeyPath, signingKeyPath, plaintextPath, policy, outputPath, scheme?, aesKeyBits?, mlDsaParameterSet?})`
- `decryptAndVerifyFile({secretKeyPath, verificationKeyPath, ciphertextPath, outputPath})`
- `covercryptAddDimensionFile(...)`, `covercryptAddAttributeFile(...)`

Transfer data with `api.native.FS.writeFile(...)` and `api.native.FS.readFile(...)`. Use `legacyKeyNames: false` for `ml-dsa_pk.key` / `ml-dsa_sk.key` names rather than legacy `pqc` labels. The npm CLI uses **host paths**; see [CLI guide](cli.md).

## Standalone primitives

Instantiate with an initialized native instance or the corresponding async class factory.

| Class | Constructor | Methods |
| --- | --- | --- |
| `AesGcm` | `new AesGcm(native, {keySizeBits: 256})` | `generateKey`, `generateNonce`, `encrypt({key, nonce, plaintext, aad?})`, `decrypt(...)` |
| `MlDsa` | `new MlDsa(native, {parameterSet: MlDsaParameterSet.ML_DSA_87})` | `generateKeypair`, `getSizes`, `sign({message, secretKey})`, `verify({message, signature, publicKey})` |
| `MlKem` | `new MlKem(native, {parameterSet: MlKemParameterSet.ML_KEM_768})` | `generateKeypair`, `getSizes`, `encapsulate({publicKey})`, `decapsulate({secretKey, ciphertext})` |

The functional `api` offers `aesGcmGenerateKey/Encrypt/Decrypt`, `mlDsaGenerateKeypair/GetSizes/Sign/Verify`, and `mlKemGenerateKeypair/GetSizes/Encapsulate/Decapsulate` with corresponding typed option objects.

`MlDsa.verify` returns `false` when the signature is invalid. `MlKem.encapsulate` returns `{ciphertext, sharedSecret}`; decapsulation returns `sharedSecret` only and is **not** an authenticity check. Generate a fresh AES-GCM nonce for each encryption under the same key.

## Errors, memory and formats

Source builds cap each Emscripten and Go linear memory at 2 GiB independently.
The synchronous buffer/signature wrappers reject buffers over 256 MiB, text
over 1 MiB of UTF-8, and accumulated bridge allocations/copies over 512 MiB per
call. These limits include outputs, so an input at the buffer limit can still
fail when its encoded result is larger. Invalid sizes/ranges fail before unsafe
heap access; owned input allocations are cleared before release.

The call budget is not an aggregate process-memory quota: caller-owned arrays,
native cryptographic workspaces, Go allocations, filesystem contents and the two
independent heaps consume additional memory. Raw `api.native`, `ccall`, `malloc`
and direct FS access remain low-level interfaces. Use application input limits
and an isolated worker when processing untrusted workloads. Build and package
gates check the exact C exports plus explicit runtime helpers, Go exports and
the declared memory maxima, including the installed npm package.

- Native operation failures raise `AbeError` (`code`, `operation`), with specialized `PolicyMismatchError` and `SignatureInvalidError`. Invalid arguments can raise `TypeError`/`RangeError`.
- Modern APIs return copied buffers and release native allocations. For raw `ccall` users, manual allocation, `freeBuffer` and FFI ownership rules remain your responsibility.
- Combined authority signing/verification values are **Base64-encoded Uint8Array**. Standalone `MlDsa` returns raw key bytes.
- AES sizes: 128/192/256; ML-DSA sets: 44/65/87. Explicit parameters select V3; omitted options preserve the legacy hybrid encryption path.
- Plain `decrypt` is not signature verification. Use `decryptAndVerify` and a **trusted** verification key for authenticated plaintext.

See the [native parameter and V3 format guide](../../native/parameters.md) and [project architecture](../../architecture/README.md).

## Compatibility imports

`createPqCpAbe` and `createHybridCpAbe` are aliases for the standalone
functional factory. The default export, `createHybridCPABE`, provides the raw
Emscripten module for integrations using `ccall`, `FS`, or `ENV`.

## Functional equivalent: signature namespace { #signature-and-document-api }

Main examples use the class workflows [below](#preferred-object-workflows).
For existing functional integrations, `createPqCpAbe()` / `createHybridCpAbe()` return an SDK whose `signatures`
property is the public signature namespace. Import `SignatureAlgorithm` and
`DocumentFormat` from the same package. Do not call private Rust/Go FFI exports.
Factories initialize asynchronously; operations on initialized handles are
synchronous. Use `try/finally` and `key.close()` / `profile.close()`.

| Family | Operations |
| --- | --- |
| Keys | `generateKey`, `importKey`, `importMlDsa`, handle `exportKey` |
| Detached | key `sign`, namespace `verify` |
| PKI | key `csr`, `issueCertificate`; namespace `verifyCsr`, `verifyCertificateChain` |
| Documents | key `signDocument`, `encryptAndSignDocument`; namespace `verifyDocument`, `documentCertificate`, `decryptAndVerifyDocument` |
| Server | key `countersignDocument`, `signCiphertext`; namespace `verifyCiphertext` |
| Migration | key `updateDetached`, `updateLegacyCiphertext`, `updateLegacyFile` |
| Profiles | `createUserProfile`, `loadUserProfile`, profile signing/decryption methods |
| Files | key `encryptAndSignFile`; namespace `decryptAndVerifyFile` |

Keys, certificates and documents are `Uint8Array`. DER certificate trust is
explicit; there is no implicit PKIX or revocation lookup. In **6.2.1-beta source builds**,
`exportKey` defaults to unencrypted DER PKCS#8; public SDK 6.2.0 uses the old SDK
format. The beta adds `exportPkcs8`, `exportPkcs12`, namespace `importPkcs8`,
`importPkcs12`, facade `SignatureKey.fromPkcs8` / `fromPkcs12`,
`checkCertificateCrl` and `verifyCertificateChainWithCrls`. These require the matching
source-built runtime. See [key exchange and offline CRLs](../../post-quantum-digital-signature/offline-pki.md).
PFX export uses RFC 9879 PBMAC1 with a 32-byte salt/key and 600000 MAC iterations;
set `exportPkcs12(certificate, {password, macIterations: 700000})` to configure it.
Import accepts both PBMAC1 and legacy PKCS#12 MACs.
File paths are Emscripten virtual paths,
including in Node; use Node filesystem APIs to transfer host file bytes.
Profile files are not automatically durable across browser reloads.

Generic document fields are `document`/`format`; PDF conveniences and several
migration/countersign options retain the `pdf` field. Use the exact declarations
below rather than inferring field names from another binding.

[Browser example](README.md#browser-example-sign-a-pdf-locally) ·
[PDF guide](../../post-quantum-digital-signature/README.md) ·
[Errors](../../sdk/reference/errors.md)

### Complete signature TypeScript interfaces

This section reproduces the signature interfaces from `loader.d.mts`; the
existing sections above cover ABE, primitive, file and compatibility interfaces.

```typescript
export interface SignatureKeyOptions extends ModuleCreationOptions {
  native?: NativeModule; algorithm?: SignatureAlgorithmValue; verificationOnly?: boolean;
}
export class SignatureKey {
  readonly native: NativeModule;
  constructor(native: NativeModule, options?: { algorithm?: SignatureAlgorithmValue; encoded?: Uint8Array;
    publicKey?: Uint8Array; secretKey?: Uint8Array; parameterSet?: MlDsaParameterValue; verificationOnly?: boolean });
  static create(options?: SignatureKeyOptions): Promise<SignatureKey>;
  static fromEncoded(encoded: Uint8Array, options?: ModuleCreationOptions & { native?: NativeModule }): Promise<SignatureKey>;
  static fromMlDsa(keys: KeyPair & { parameterSet?: MlDsaParameterValue }, options?: ModuleCreationOptions & { native?: NativeModule }): Promise<SignatureKey>;
  verify(options: Parameters<SignatureApi['verify']>[0]): boolean;
  verifyDocument(options: Parameters<SignatureApi['verifyDocument']>[0]): SignatureAlgorithmValue;
  verifyPdf(options: Parameters<SignatureApi['verifyPdf']>[0]): SignatureAlgorithmValue;
  documentCertificate(document: Uint8Array, options?: { format?: DocumentFormatValue; index?: number }): Uint8Array;
  pdfCertificate(pdf: Uint8Array, options?: { index?: number }): Uint8Array;
  verifyCsr(options: Parameters<SignatureApi['verifyCsr']>[0]): void;
  verifyCertificateChain(options: Parameters<SignatureApi['verifyCertificateChain']>[0]): void;
  verifyCiphertext(options: Parameters<SignatureApi['verifyCiphertext']>[0]): Uint8Array;
  readonly publicKey: Uint8Array; readonly algorithm: SignatureAlgorithmValue;
  close(): void;
  exportKey(): Uint8Array;
  sign(message: Uint8Array, options?: { context?: Uint8Array }): Uint8Array;
  csr(subject: string): Uint8Array;
  issueCertificate(options: CertificateOptions & {
    subjectPublicKey?: Uint8Array; subjectAlgorithm?: SignatureAlgorithmValue; issuerCertificate?: Uint8Array;
  }): Uint8Array;
  signPdf(pdf: Uint8Array, certificate: Uint8Array, options?: { certificates?: Uint8Array[] }): Uint8Array;
  signDocument(document: Uint8Array, certificate: Uint8Array, options?: { format?: DocumentFormatValue; certificates?: Uint8Array[] }): Uint8Array;
  encryptAndSignDocument(options: DocumentEncryptionOptions): Uint8Array;
  encryptAndSignFile(options: { publicKeyFile:string;certificateFile:string;documentFile:string;policy:string;
    outputFile:string;format?:DocumentFormatValue;scheme?:SchemeValue;aesKeyBits?:128|192|256 }):void;
  signCiphertext(ciphertext: Uint8Array, options?: { metadata?: Uint8Array }): Uint8Array;
  countersignDocument(options: {
    ciphertext: Uint8Array; userCertificate: Uint8Array; serverCertificate: Uint8Array;
    abeUserKey: Uint8Array; abePublicKey: Uint8Array; policy: string; scheme?: SchemeValue;
    aesKeyBits?: 128 | 192 | 256; certificates?: Uint8Array[]; at?: UnixSeconds;format?:DocumentFormatValue;
  }): Uint8Array;
  updateDetached(options: { pdf: Uint8Array; oldSignature: Uint8Array; oldPublicKey: Uint8Array;
    oldAlgorithm: SignatureAlgorithmValue; newCertificate: Uint8Array; oldContext?: Uint8Array }): Uint8Array;
  updateLegacyCiphertext(options: { ciphertext: Uint8Array; abeUserKey: Uint8Array;
    oldVerificationKey: Uint8Array; newCertificate: Uint8Array;format?:DocumentFormatValue }): Uint8Array;
  updateLegacyFile(options:{certificateFile:string;abePrivateKeyFile:string;oldVerifyKeyFile:string;ciphertextFile:string;
    outputFile:string;format?:DocumentFormatValue}):void;
}
/** Paths are in Emscripten's virtual filesystem. Explicitly close native handles. */
export class UserProfile {
  constructor(native: NativeModule, directory: string);
  static create(options: ModuleCreationOptions & { native?: NativeModule; directory: string;
    abeUserKey: Uint8Array; algorithm?: SignatureAlgorithmValue }): Promise<UserProfile>;
  static load(directory: string, options?: ModuleCreationOptions & { native?: NativeModule }): Promise<UserProfile>;
  readonly publicKey: Uint8Array; readonly algorithm: SignatureAlgorithmValue;
  close(): void;
  sign(message: Uint8Array, options?: { context?: Uint8Array }): Uint8Array;
  decrypt(ciphertext: Uint8Array): Uint8Array;
  decryptAndVerify(ciphertext: Uint8Array, serverPublicKey: Uint8Array): Uint8Array;
  certificate(options: CertificateOptions): Uint8Array;
  csr(subject: string): Uint8Array;
  signPdf(pdf: Uint8Array, certificate: Uint8Array, options?: { certificates?: Uint8Array[] }): Uint8Array;
  signDocument(document: Uint8Array, certificate: Uint8Array, options?: { format?: DocumentFormatValue; certificates?: Uint8Array[] }): Uint8Array;
  encryptAndSignDocument(options: DocumentEncryptionOptions): Uint8Array;
  decryptPdf(ciphertext: Uint8Array, expectedCertificate: Uint8Array, options?: RevisionOptions): Uint8Array;
  decryptAndVerifyDocument(ciphertext:Uint8Array,expectedCertificate:Uint8Array,options?:RevisionOptions):Uint8Array;
}
export interface SignatureApi {
  generateKey(options?: { algorithm?: SignatureAlgorithmValue }): SignatureKey;
  importKey(encoded: Uint8Array): SignatureKey;
  importMlDsa(options: KeyPair & { parameterSet?: MlDsaParameterValue }): SignatureKey;
  createUserProfile(options: { directory: string; abeUserKey: Uint8Array; algorithm?: SignatureAlgorithmValue }): UserProfile;
  loadUserProfile(directory: string): UserProfile;
  verify(options: { message: Uint8Array; signature: Uint8Array; publicKey: Uint8Array;
    algorithm: SignatureAlgorithmValue; context?: Uint8Array }): boolean;
  verifyCsr(options: { csr: Uint8Array; expectedPublicKey: Uint8Array; algorithm: SignatureAlgorithmValue }): void;
  verifyPdf(options: RevisionOptions & { pdf: Uint8Array; expectedCertificate: Uint8Array }): SignatureAlgorithmValue;
  verifyDocument(options:RevisionOptions & {document:Uint8Array;expectedCertificate:Uint8Array}):SignatureAlgorithmValue;
  pdfCertificate(pdf: Uint8Array, options?: { index?: number }): Uint8Array;
  documentCertificate(document:Uint8Array,options?:{format?:DocumentFormatValue;index?:number}):Uint8Array;
  verifyCertificateChain(options: { leaf: Uint8Array; anchor: Uint8Array; intermediates?: Uint8Array[]; at?: UnixSeconds }): void;
  verifyCiphertext(options: { envelope: Uint8Array; serverPublicKey: Uint8Array;
    algorithm: SignatureAlgorithmValue; expectedMetadata?: Uint8Array }): Uint8Array;
  decryptPdf(options: RevisionOptions & { abeUserKey: Uint8Array; ciphertext: Uint8Array;
    expectedCertificate: Uint8Array }): Uint8Array;
  decryptAndVerifyDocument(options:RevisionOptions & {abeUserKey:Uint8Array;ciphertext:Uint8Array;expectedCertificate:Uint8Array}):Uint8Array;
  decryptAndVerifyFile(options:{privateKeyFile:string;certificateFile:string;ciphertextFile:string;outputFile:string;
    format?:DocumentFormatValue;index?:number;at?:UnixSeconds;requireCurrentRevision?:boolean}):void;
}
```

## Preferred object workflows

`abe.keygenWithSigning` now delegates to native
`hybrid_cpabe_genkeyBuffer_with_signing`. Client-only
`abe.createUserKeys({secretKey, algorithm?})` delegates to
`hybrid_cpabe_createUserKeysBuffer_with_signing`; it does not issue an ABE key
or require master/server signing secrets. Both require a rebuilt WASM artifact.
See [user key provisioning](../../sdk/guides/user-key-provisioning.md).

Import `PqCpAbe`, `SignatureKey` and `UserProfile` from the package root.
`await PqCpAbe.create(...)` initializes the ABE runtime. Reuse it with
`new SignatureKey(abe.native, {algorithm})`, or use `SignatureKey.create(...)`
for independent signing. `fromEncoded` and `fromMlDsa` are asynchronous factories
with optional `{native}` for sharing. Operations are synchronous after creation.

`abe.keygenWithSigning({masterSecretKey, attributes, algorithm?})` returns owned
`UserSigningKeys` with `secretKey`, `signer`, `publicKey` and `close()`. These are
unique per-user signing keys, not the server pair from `setupWithSigning`.
`SignatureKey.create({verificationOnly:true})` initializes only a verifier,
without generating signing keys. Explicit expected public keys/certificates
remain mandatory; an instance does not silently establish trust in itself.

| Facade method | Important option fields |
| --- | --- |
| `encryptAndSignDocument` | `publicKey`, `document`, `policy`, `signer`, `certificate`, `format?`, `certificates?`, `aesKeyBits?` |
| `decryptAndVerifyDocument` | `secretKey`, `ciphertext`, `expectedCertificate`, `index?`, `at?`, `requireCurrentRevision?`, `format?` |
| `countersignDocument` | `publicKey`, `secretKey`, `ciphertext`, `policy`, `signer`, `userCertificate`, `serverCertificate`, optional document/encryption options |
| `updateLegacyCiphertext` | `secretKey`, `ciphertext`, `oldVerificationKey`, `signer`, `certificate`, `format?` |
| `encryptAndSignDocumentFile` | `signer`, `publicKeyFile`, `certificateFile`, `documentFile`, `policy`, `outputFile`, optional format/AES size |
| `decryptAndVerifyDocumentFile` | `privateKeyFile`, `certificateFile`, `ciphertextFile`, `outputFile`, optional revision/format options |

The facade fixes `scheme` to its own configuration. Buffer operations can use
a signer in another runtime because native handles never cross that boundary.
File operations require `signer.native === abe.native`, since paths are in the
runtime's virtual filesystem. `UserProfile.create({native, directory, abeUserKey,
algorithm?})` and `UserProfile.load(directory,{native})` preserve existing profile
semantics. Key/profile objects must be closed explicitly in `finally`.

Functional `createPqCpAbe` and `sdk.signatures` entry points remain supported
for compatibility and functional equivalents. Source modules are organized in
`signatures/` and `user_profile/`, and both directories ship in npm/WASM packages.
