// SPDX-License-Identifier: Apache-2.0
export const Scheme: Readonly<{ AC17: 0; TKN20: 1; COVERCRYPT: 2 }>;
export type SchemeValue = typeof Scheme[keyof typeof Scheme];
export const KemMode: Readonly<{ CLASSIC: 0; POST_QUANTUM: 1; HYBRIDIZED: 2 }>;
export type KemModeValue = typeof KemMode[keyof typeof KemMode];
export const MlDsaParameterSet: Readonly<{ ML_DSA_44: 44; ML_DSA_65: 65; ML_DSA_87: 87 }>;
export type MlDsaParameterValue = typeof MlDsaParameterSet[keyof typeof MlDsaParameterSet];
export const MlKemParameterSet: Readonly<{ ML_KEM_512: 512; ML_KEM_768: 768; ML_KEM_1024: 1024 }>;
export type MlKemParameterValue = typeof MlKemParameterSet[keyof typeof MlKemParameterSet];
export interface KeyPair { publicKey: Uint8Array; secretKey: Uint8Array }
export const SignatureAlgorithm: Readonly<{
  ML_DSA_44_ED25519: 0; ML_DSA_65_ED25519: 1; ML_DSA_87_ED448: 2; ML_DSA_87_ECDSA_P384: 3;
  ML_DSA_44: 44; ML_DSA_65: 65; ML_DSA_87: 87;
}>;
export type SignatureAlgorithmValue = 0 | 1 | 2 | 3 | 44 | 65 | 87;
export const DocumentFormat: Readonly<{ PDF: 1 }>;
export type DocumentFormatValue = typeof DocumentFormat[keyof typeof DocumentFormat];
export type UnixSeconds = number | bigint;
export const RevocationStatus: Readonly<{ UNKNOWN: 0; GOOD: 1; REVOKED: 2 }>;
export type RevocationStatusValue = 0 | 1 | 2;
export interface Pkcs12Identity {
  /** Owned key: close explicitly. Certificates do not imply trust or path order. */
  key: SignatureKey; certificate: Uint8Array; certificates: Uint8Array[];
}
export interface CrlCheckOptions {
  certificate: Uint8Array; issuer: Uint8Array; crl?: Uint8Array; at?: UnixSeconds;
}
export interface ChainCrlOptions {
  leaf: Uint8Array; anchor: Uint8Array; intermediates?: Uint8Array[];
  /** One CRL per non-anchor certificate; empty entries yield UNKNOWN. */
  crls: Uint8Array[]; at?: UnixSeconds;
}
export interface CertificateOptions {
  subject: string; notBefore: UnixSeconds; notAfter: UnixSeconds; isCa?: boolean;
}
export interface PdfEncryptionOptions {
  pdf: Uint8Array; certificate: Uint8Array; abePublicKey: Uint8Array; policy: string;
  scheme?: SchemeValue; aesKeyBits?: 128 | 192 | 256; certificates?: Uint8Array[];
}
export type DocumentEncryptionOptions = Omit<PdfEncryptionOptions,'pdf'> & { format?: DocumentFormatValue } &
  ({ document: Uint8Array; pdf?: never } | { pdf: Uint8Array; document?: never });
export interface RevisionOptions { index?: number; at?: UnixSeconds; requireCurrentRevision?: boolean; format?: DocumentFormatValue }
export interface SignatureKeyOptions extends ModuleCreationOptions {
  native?: NativeModule; algorithm?: SignatureAlgorithmValue; verificationOnly?: boolean;
}
export class SignatureKey {
  readonly native: NativeModule;
  constructor(native: NativeModule, options?: { algorithm?: SignatureAlgorithmValue; encoded?: Uint8Array;
    publicKey?: Uint8Array; secretKey?: Uint8Array; parameterSet?: MlDsaParameterValue; verificationOnly?: boolean });
  static create(options?: SignatureKeyOptions): Promise<SignatureKey>;
  static fromEncoded(encoded: Uint8Array, options?: ModuleCreationOptions & { native?: NativeModule }): Promise<SignatureKey>;
  static fromPkcs8(encoded: Uint8Array, options?: ModuleCreationOptions & { native?: NativeModule; password?: Uint8Array }): Promise<SignatureKey>;
  static fromPkcs12(encoded: Uint8Array, options: ModuleCreationOptions & { native?: NativeModule; password: Uint8Array }): Promise<Pkcs12Identity>;
  static fromMlDsa(keys: KeyPair & { parameterSet?: MlDsaParameterValue }, options?: ModuleCreationOptions & { native?: NativeModule }): Promise<SignatureKey>;
  verify(options: Parameters<SignatureApi['verify']>[0]): boolean;
  verifyDocument(options: Parameters<SignatureApi['verifyDocument']>[0]): SignatureAlgorithmValue;
  verifyPdf(options: Parameters<SignatureApi['verifyPdf']>[0]): SignatureAlgorithmValue;
  documentCertificate(document: Uint8Array, options?: { format?: DocumentFormatValue; index?: number }): Uint8Array;
  pdfCertificate(pdf: Uint8Array, options?: { index?: number }): Uint8Array;
  verifyCsr(options: Parameters<SignatureApi['verifyCsr']>[0]): void;
  verifyCertificateChain(options: Parameters<SignatureApi['verifyCertificateChain']>[0]): void;
  checkCertificateCrl(options: CrlCheckOptions): RevocationStatusValue;
  verifyCertificateChainWithCrls(options: ChainCrlOptions): RevocationStatusValue;
  verifyCiphertext(options: Parameters<SignatureApi['verifyCiphertext']>[0]): Uint8Array;
  readonly publicKey: Uint8Array; readonly algorithm: SignatureAlgorithmValue;
  close(): void;
  exportKey(): Uint8Array;
  /** DER; omit password for plaintext, pass empty bytes for encrypted empty password. */
  exportPkcs8(options?: { password?: Uint8Array | null }): Uint8Array;
  exportPkcs12(certificate: Uint8Array, options: { password: Uint8Array; certificates?: Uint8Array[]; macIterations?: number }): Uint8Array;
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
  keygenWithSigning(options: KeygenOptions & { scheme?: SchemeValue; algorithm?: SignatureAlgorithmValue }): UserSigningKeys;
  createUserKeys(options: { secretKey: Uint8Array; algorithm?: SignatureAlgorithmValue }): UserSigningKeys;
  generateKey(options?: { algorithm?: SignatureAlgorithmValue }): SignatureKey;
  importKey(encoded: Uint8Array): SignatureKey;
  importPkcs8(encoded: Uint8Array, options?: { password?: Uint8Array }): SignatureKey;
  importPkcs12(encoded: Uint8Array, options: { password: Uint8Array }): Pkcs12Identity;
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
  checkCertificateCrl(options: CrlCheckOptions): RevocationStatusValue;
  verifyCertificateChainWithCrls(options: ChainCrlOptions): RevocationStatusValue;
  verifyCiphertext(options: { envelope: Uint8Array; serverPublicKey: Uint8Array;
    algorithm: SignatureAlgorithmValue; expectedMetadata?: Uint8Array }): Uint8Array;
  decryptPdf(options: RevisionOptions & { abeUserKey: Uint8Array; ciphertext: Uint8Array;
    expectedCertificate: Uint8Array }): Uint8Array;
  decryptAndVerifyDocument(options:RevisionOptions & {abeUserKey:Uint8Array;ciphertext:Uint8Array;expectedCertificate:Uint8Array}):Uint8Array;
  decryptAndVerifyFile(options:{privateKeyFile:string;certificateFile:string;ciphertextFile:string;outputFile:string;
    format?:DocumentFormatValue;index?:number;at?:UnixSeconds;requireCurrentRevision?:boolean}):void;
}
export interface KemEncapsulation { ciphertext: Uint8Array; sharedSecret: Uint8Array }
export class AbeError extends Error {
  constructor(code: number, operation: string, detail: string);
  code: number;
  operation: string;
}
export class PolicyMismatchError extends AbeError {}
export class SignatureInvalidError extends AbeError {}
export interface AuthorityKeys {
  publicKey: Uint8Array;
  masterSecretKey: Uint8Array;
}
export interface AuthoritySigningKeys extends AuthorityKeys {
  /** Native setup format: Base64-encoded bytes. */
  verificationKey: Uint8Array;
  signingKey: Uint8Array;
}
export interface SchemeOptions { scheme?: SchemeValue }
export type AesKeyBits = 128 | 192 | 256;
export interface DsaOptions { mlDsaParameterSet?: MlDsaParameterValue }
export interface EncryptionOptions { aesKeyBits?: AesKeyBits }
export interface MlDsaSizes { publicKey: number; secretKey: number; signature: number }
export interface MlKemSizes { publicKey: number; secretKey: number; ciphertext: number; sharedSecret: number }
export interface DimensionOptions { masterSecretKey: Uint8Array; dimensionJson: string }
export interface AttributeOptions {
  masterSecretKey: Uint8Array; dimension: string; attribute: string; after?: string | null;
}
export interface NativeModule {
  ccall(name: string, returnType: string | null, argumentTypes: string[], arguments_: unknown[]): any;
  HEAPU8: Uint8Array;
  _malloc(size: number): number;
  _free(pointer: number): void;
  _freeBuffer(pointer: number): void;
  FS: {
    writeFile(path: string, data: string | Uint8Array): void;
    readFile(path: string): Uint8Array;
    mkdir(path: string): void;
    unlink(path: string): void;
  };
  ENV: Record<string, string>;
  [name: string]: any;
}
export interface ModuleOptions {
  preRun?: Array<(module: NativeModule) => void>;
  [name: string]: unknown;
}
/** File paths refer to Emscripten's virtual filesystem, not the host filesystem. */
export interface HybridCpAbe {
  readonly native: NativeModule;
  readonly signatures: SignatureApi;
  covercryptSetup(options: { configJson: string; mode?: KemModeValue }): AuthorityKeys;
  covercryptMlKemParameterSet(): 768;
  covercryptAddDimension(options: DimensionOptions & { mode?: KemModeValue }): AuthorityKeys;
  covercryptAddAttribute(options: AttributeOptions): AuthorityKeys;
  covercryptAddDimensionFile(options: Omit<DimensionOptions, 'masterSecretKey'> & {
    masterSecretKeyPath: string; outputPath: string;
  }): void;
  covercryptAddAttributeFile(options: Omit<AttributeOptions, 'masterSecretKey'> & {
    masterSecretKeyPath: string; outputPath: string;
  }): void;
  aesGcmGenerateKey(options?: { keySizeBits?: 128 | 192 | 256 }): Uint8Array;
  aesGcmEncrypt(options: { key: Uint8Array; iv: Uint8Array; plaintext: Uint8Array; aad?: Uint8Array }): Uint8Array;
  aesGcmDecrypt(options: { key: Uint8Array; iv: Uint8Array; ciphertext: Uint8Array; aad?: Uint8Array }): Uint8Array;
  mlDsaGenerateKeypair(options?: { parameterSet?: MlDsaParameterValue }): KeyPair;
  mlDsaGetSizes(options?: { parameterSet?: MlDsaParameterValue }): MlDsaSizes;
  mlDsaSign(options: { message: Uint8Array; secretKey: Uint8Array; parameterSet?: MlDsaParameterValue }): Uint8Array;
  mlDsaVerify(options: { message: Uint8Array; signature: Uint8Array; publicKey: Uint8Array; parameterSet?: MlDsaParameterValue }): boolean;
  mlKemGenerateKeypair(options?: { parameterSet?: MlKemParameterValue }): KeyPair;
  mlKemGetSizes(options?: { parameterSet?: MlKemParameterValue }): MlKemSizes;
  mlKemEncapsulate(options: { publicKey: Uint8Array; parameterSet?: MlKemParameterValue }): KemEncapsulation;
  mlKemDecapsulate(options: { secretKey: Uint8Array; ciphertext: Uint8Array; parameterSet?: MlKemParameterValue }): Uint8Array;
  setup(options?: SchemeOptions): AuthorityKeys;
  setupWithSigning(options?: SchemeOptions & DsaOptions): AuthoritySigningKeys;
  generateSecretKey(options: SchemeOptions & { masterSecretKey: Uint8Array; attributes: string }): Uint8Array;
  encrypt(options: SchemeOptions & EncryptOptions): Uint8Array;
  decrypt(options: { secretKey: Uint8Array; ciphertext: Uint8Array }): Uint8Array;
  encryptAndSign(options: SchemeOptions & EncryptOptions & DsaOptions & {
    signingKey: Uint8Array;
  }): Uint8Array;
  decryptAndVerify(options: {
    secretKey: Uint8Array; verificationKey: Uint8Array; ciphertext: Uint8Array;
  }): Uint8Array;
  setupFiles(options: SchemeOptions & { outputPath: string }): void;
  setupFilesWithSigning(options: SchemeOptions & DsaOptions & { outputPath: string; legacyKeyNames?: boolean }): void;
  generateSecretKeyFile(options: SchemeOptions & {
    masterSecretKeyPath: string; attributes: string; outputPath: string;
  }): void;
  encryptFile(options: SchemeOptions & EncryptionOptions & {
    publicKeyPath: string; plaintextPath: string; policy: string; outputPath: string;
  }): void;
  decryptFile(options: { secretKeyPath: string; ciphertextPath: string; outputPath: string }): void;
  encryptAndSignFile(options: SchemeOptions & EncryptionOptions & DsaOptions & {
    publicKeyPath: string; signingKeyPath: string; plaintextPath: string; policy: string; outputPath: string;
  }): void;
  decryptAndVerifyFile(options: {
    secretKeyPath: string; verificationKeyPath: string; ciphertextPath: string; outputPath: string;
  }): void;
  getVersion(): string;
}
/** Existing raw Emscripten factory, preserved for compatibility. */
export default function createHybridCPABE(options?: ModuleOptions): Promise<NativeModule>;
/** Modern facade with camelCase names, copied buffers and typed native errors. */
export function createHybridCpAbe(options?: ModuleOptions): Promise<HybridCpAbe>;
export type PqCpAbeApi = HybridCpAbe;
export function createPqCpAbe(options?: ModuleOptions): Promise<PqCpAbeApi>;

export interface ModuleCreationOptions { moduleOptions?: ModuleOptions }
export interface CoverCryptOptions {
  config?: Record<string, unknown> | string;
  mode?: KemModeValue;
  /** This CoverCrypt build accepts 768. Other sets are rejected. */
  parameterSet?: MlKemParameterValue;
}
export interface PqCpAbeOptions extends CoverCryptOptions { scheme?: SchemeValue }
export type KeygenOptions = { masterSecretKey: Uint8Array; attributes: string };
export type EncryptOptions = EncryptionOptions & { publicKey: Uint8Array; plaintext: Uint8Array; policy: string };
export type DecryptOptions = { secretKey: Uint8Array; ciphertext: Uint8Array };
export interface UserSigningKeys {
  readonly secretKey: Uint8Array; readonly signer: SignatureKey; readonly publicKey: Uint8Array;
  close(): void;
}
export abstract class BaseCPABE {
  constructor(native: NativeModule);
  readonly native: NativeModule;
  readonly api: HybridCpAbe;
  abstract readonly scheme: SchemeValue;
  abstract setup(): AuthorityKeys;
  abstract keygen(options: KeygenOptions): Uint8Array;
  abstract encrypt(options: EncryptOptions): Uint8Array;
  abstract decrypt(options: DecryptOptions): Uint8Array;
  generateSecretKey(options: KeygenOptions): Uint8Array;
  keygenWithSigning(options: KeygenOptions & { algorithm?: SignatureAlgorithmValue }): UserSigningKeys;
  createUserKeys(options: { secretKey: Uint8Array; algorithm?: SignatureAlgorithmValue }): UserSigningKeys;
  setupWithSigning(options?: DsaOptions): AuthoritySigningKeys;
  encryptAndSign(options: EncryptOptions & DsaOptions & { signingKey: Uint8Array }): Uint8Array;
  decryptAndVerify(options: DecryptOptions & { verificationKey: Uint8Array }): Uint8Array;
  encryptAndSignDocument(options: Omit<DocumentEncryptionOptions, 'abePublicKey' | 'scheme' | 'pdf' | 'document'> & {
    publicKey: Uint8Array; document: Uint8Array; policy: string; signer: SignatureKey }): Uint8Array;
  decryptAndVerifyDocument(options: DecryptOptions & RevisionOptions & { expectedCertificate: Uint8Array }): Uint8Array;
  countersignDocument(options: Omit<Parameters<SignatureKey['countersignDocument']>[0], 'abeUserKey' | 'abePublicKey' | 'scheme'> & {
    publicKey: Uint8Array; secretKey: Uint8Array; signer: SignatureKey }): Uint8Array;
  updateLegacyCiphertext(options: { ciphertext: Uint8Array; secretKey: Uint8Array; oldVerificationKey: Uint8Array;
    signer: SignatureKey; certificate: Uint8Array; format?: DocumentFormatValue }): Uint8Array;
  encryptAndSignDocumentFile(options: Omit<Parameters<SignatureKey['encryptAndSignFile']>[0], 'scheme'> & { signer: SignatureKey }): void;
  decryptAndVerifyDocumentFile(options: Parameters<SignatureApi['decryptAndVerifyFile']>[0]): void;
}
declare class ConcreteCPABE extends BaseCPABE {
  readonly scheme: SchemeValue;
  setup(): AuthorityKeys;
  keygen(options: KeygenOptions): Uint8Array;
  encrypt(options: EncryptOptions): Uint8Array;
  decrypt(options: DecryptOptions): Uint8Array;
}
export class AC17CPABE extends ConcreteCPABE {
  constructor(native: NativeModule);
  static create(options?: ModuleCreationOptions): Promise<AC17CPABE>;
}
export class TKN20CPABE extends ConcreteCPABE {
  constructor(native: NativeModule);
  static create(options?: ModuleCreationOptions): Promise<TKN20CPABE>;
}
export class CoverCryptABE extends ConcreteCPABE {
  constructor(native: NativeModule, options?: CoverCryptOptions);
  static create(options?: CoverCryptOptions & ModuleCreationOptions): Promise<CoverCryptABE>;
  readonly mode: KemModeValue;
  readonly parameterSet: 768;
  addDimension(options: DimensionOptions): AuthorityKeys;
  addAttribute(options: AttributeOptions): AuthorityKeys;
}
export class PqCpAbe extends ConcreteCPABE {
  constructor(native: NativeModule, options?: PqCpAbeOptions);
  static create(options?: PqCpAbeOptions & ModuleCreationOptions): Promise<PqCpAbe>;
  readonly backend: BaseCPABE;
}
export class AesGcm {
  constructor(native: NativeModule, options?: { keySizeBits?: 128 | 192 | 256 });
  static create(options?: { keySizeBits?: 128 | 192 | 256 } & ModuleCreationOptions): Promise<AesGcm>;
  readonly keySizeBits: 128 | 192 | 256;
  generateKey(): Uint8Array;
  generateNonce(): Uint8Array;
  encrypt(options: { key: Uint8Array; nonce: Uint8Array; plaintext: Uint8Array; aad?: Uint8Array }): Uint8Array;
  decrypt(options: { key: Uint8Array; nonce: Uint8Array; ciphertext: Uint8Array; aad?: Uint8Array }): Uint8Array;
}
export class MlDsa {
  constructor(native: NativeModule, options?: { parameterSet?: MlDsaParameterValue });
  static create(options?: { parameterSet?: MlDsaParameterValue } & ModuleCreationOptions): Promise<MlDsa>;
  readonly parameterSet: MlDsaParameterValue;
  generateKeypair(): KeyPair;
  getSizes(): MlDsaSizes;
  sign(options: { message: Uint8Array; secretKey: Uint8Array }): Uint8Array;
  verify(options: { message: Uint8Array; signature: Uint8Array; publicKey: Uint8Array }): boolean;
}
export class MlKem {
  constructor(native: NativeModule, options?: { parameterSet?: MlKemParameterValue });
  static create(options?: { parameterSet?: MlKemParameterValue } & ModuleCreationOptions): Promise<MlKem>;
  readonly parameterSet: MlKemParameterValue;
  generateKeypair(): KeyPair;
  getSizes(): MlKemSizes;
  encapsulate(options: { publicKey: Uint8Array }): KemEncapsulation;
  decapsulate(options: { secretKey: Uint8Array; ciphertext: Uint8Array }): Uint8Array;
}
