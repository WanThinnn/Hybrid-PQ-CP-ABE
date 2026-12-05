// SPDX-License-Identifier: Apache-2.0
import { AbeError } from '../utils/errors.mjs';
import { budget, boundedText, heapRange } from '../runtime/limits.mjs';
import { SignatureAlgorithm, DocumentFormat } from '../models/enums.mjs';
import createNative from '../runtime/native.mjs';
import { createNativeUserProfile } from '../user_profile/native-profile.mjs';
import { splitCertificates } from './formats.mjs';
const signatureKeys = new WeakSet();
export const isSignatureKey = value => signatureKeys.has(value);

/** Public class facade. The wrapped native handle stays with its own runtime. */
export class SignatureKey {
  #key; #api; #native; #closed = false;
  constructor(native, { algorithm = 87, encoded, publicKey, secretKey, parameterSet = 87,
                         verificationOnly = false } = {}) {
    signatureKeys.add(this);
    this.#native = native;
    this.#api = createSignatureApi(native);
    if (verificationOnly) this.#key = null;
    else if (encoded !== undefined) this.#key = this.#api.importKey(encoded);
    else if (publicKey !== undefined || secretKey !== undefined)
      this.#key = this.#api.importMlDsa({ publicKey, secretKey, parameterSet });
    else this.#key = this.#api.generateKey({ algorithm });
  }
  static async create({ native, moduleOptions = {}, ...options } = {}) {
    return new this(native ?? await createNative(moduleOptions), options);
  }
  static async fromEncoded(encoded, options = {}) { return this.create({ ...options, encoded }); }
  static async fromPkcs8(encoded, { password = new Uint8Array(), ...options } = {}) {
    const owner = await this.create({ ...options, verificationOnly: true });
    try { owner.#key = owner.#api.importPkcs8(encoded, { password }); return owner; }
    catch (error) { owner.close(); throw error; }
  }
  static async fromPkcs12(encoded, { password, ...options } = {}) {
    const owner = await this.create({ ...options, verificationOnly: true });
    try {
      const identity = owner.#api.importPkcs12(encoded, { password });
      owner.#key = identity.key;
      return { ...identity, key: owner };
    } catch (error) { owner.close(); throw error; }
  }
  static async fromMlDsa(keys, options = {}) { return this.create({ ...options, ...keys }); }
  #open() { if (this.#closed) throw new Error('SignatureKey is closed'); return this.#api; }
  #signer() { this.#open(); if (!this.#key) throw new Error('Verification-only SignatureKey'); return this.#key; }
  get publicKey() { return this.#signer().publicKey; }
  get native() { return this.#native; }
  get algorithm() { return this.#signer().algorithm; }
  close() { if (!this.#closed) { this.#key?.close(); this.#closed = true; } }
  exportKey() { return this.#signer().exportKey(); }
  exportPkcs8(options) { return this.#signer().exportPkcs8(options); }
  exportPkcs12(certificate, options) { return this.#signer().exportPkcs12(certificate, options); }
  sign(message, options) { return this.#signer().sign(message, options); }
  csr(subject) { return this.#signer().csr(subject); }
  issueCertificate(options) { return this.#signer().issueCertificate(options); }
  signDocument(document, certificate, options) { return this.#signer().signDocument(document, certificate, options); }
  signPdf(pdf, certificate, options) { return this.#signer().signPdf(pdf, certificate, options); }
  encryptAndSignDocument(options) { return this.#signer().encryptAndSignDocument(options); }
  encryptAndSignFile(options) { return this.#signer().encryptAndSignFile(options); }
  signCiphertext(ciphertext, options) { return this.#signer().signCiphertext(ciphertext, options); }
  countersignDocument(options) { return this.#signer().countersignDocument(options); }
  updateDetached(options) { return this.#signer().updateDetached(options); }
  updateLegacyCiphertext(options) { return this.#signer().updateLegacyCiphertext(options); }
  updateLegacyFile(options) { return this.#signer().updateLegacyFile(options); }
  verify(options) { return this.#open().verify(options); }
  verifyDocument(options) { return this.#open().verifyDocument(options); }
  verifyPdf(options) { return this.#open().verifyPdf(options); }
  documentCertificate(document, options) { return this.#open().documentCertificate(document, options); }
  pdfCertificate(pdf, options) { return this.#open().pdfCertificate(pdf, options); }
  verifyCsr(options) { return this.#open().verifyCsr(options); }
  verifyCertificateChain(options) { return this.#open().verifyCertificateChain(options); }
  checkCertificateCrl(options) { return this.#open().checkCertificateCrl(options); }
  verifyCertificateChainWithCrls(options) { return this.#open().verifyCertificateChainWithCrls(options); }
  verifyCiphertext(options) { return this.#open().verifyCiphertext(options); }
}


const output = type => ({ output: type });
const chain = (values, max = 16) => ({ chain: values, max });
const empty = () => new Uint8Array();
const bytes = value => { if (!(value instanceof Uint8Array)) throw new TypeError('Expected Uint8Array'); return value; };
const algorithm = value => { if (!Object.values(SignatureAlgorithm).includes(value)) throw new RangeError('Invalid signature algorithm'); return value; };
const formatId = value => { if (!Object.values(DocumentFormat).includes(value)) throw new RangeError('Unsupported document format'); return value; };
const seconds = value => {
  value ??= Math.floor(Date.now() / 1000);
  if ((typeof value !== 'number' || !Number.isSafeInteger(value)) && typeof value !== 'bigint') throw new RangeError('Invalid Unix seconds');
  const result = BigInt(value);
  if (result < 0n || result >= 2n ** 64n) throw new RangeError('Invalid Unix seconds');
  return result;
};
const indexValue = value => { if (!Number.isSafeInteger(value) || value < 0) throw new RangeError('Invalid signature index'); return value; };

/** All operations are synchronous once both native runtimes are initialized. */
export function createSignatureApi(native) {
  function call(name, values = []) {
    if (typeof native[`_${name}`] !== 'function') throw new Error(`Native runtime does not export ${name}`);
    const allocations = [], outputs = [], args = [], types = [], result = [];
    let completed = false;
    const reserve = budget();
    const add = (value, type = 'number') => { args.push(value); types.push(type); };
    const allocate = size => {
      reserve(size);
      const ptr = native._malloc(Math.max(1, size));
      if (!ptr) throw new AbeError(-6, name, 'WASM allocation failed');
      heapRange(native, ptr, size);
      allocations.push([ptr, size]); native.HEAPU8.fill(0, ptr, ptr + size); return ptr;
    };
    const input = value => {
      bytes(value); if (!value.length) return 0;
      const ptr = allocate(value.length); native.HEAPU8.set(value, ptr); return ptr;
    };
    try {
      for (const value of values) {
        if (value instanceof Uint8Array) { add(input(value)); add(value.length); }
        else if (value?.output) {
          const ptr = allocate(value.output === 'bytes' ? 8 : 4);
          outputs.push({ ptr, type: value.output }); add(ptr);
          if (value.output === 'bytes') add(ptr + 4);
        } else if (value?.chain) {
          if (!Array.isArray(value.chain) || value.chain.length > value.max) throw new RangeError('Invalid certificate/CRL array');
          const buffers = value.chain.map(bytes);
          const pointers = buffers.map(input);
          const ptr = buffers.length ? allocate(4 * buffers.length) : 0;
          const lengths = buffers.length ? allocate(4 * buffers.length) : 0;
          const view = new DataView(native.HEAPU8.buffer);
          pointers.forEach((p, i) => { view.setUint32(ptr + i * 4, p, true); view.setUint32(lengths + i * 4, buffers[i].length, true); });
          add(ptr); add(lengths); add(buffers.length);
        } else if (typeof value === 'bigint') add(value, 'bigint');
        else if (typeof value === 'string') {
          if (value.includes('\0')) throw new TypeError('Embedded NUL');
          boundedText(value);
          reserve(new TextEncoder().encode(value).length + 1);
          add(value, 'string');
        } else if (value === null) add(0);
        else if (typeof value === 'number' && Number.isSafeInteger(value)) add(value);
        else throw new TypeError('Invalid native argument');
      }
      const status = native.ccall(name, 'number', types, args);
      if (status) throw new AbeError(status, name, native.ccall('getErrorMessage', 'string', ['number'], [status]));
      const view = new DataView(native.HEAPU8.buffer);
      for (const { ptr, type } of outputs) {
        if (type !== 'bytes') result.push(type === 'int' ? view.getInt32(ptr, true) : view.getUint32(ptr, true));
        else {
          const data = view.getUint32(ptr, true), size = view.getUint32(ptr + 4, true);
          heapRange(native, data, size);
          reserve(size);
          result.push(native.HEAPU8.slice(data, data + size));
        }
      }
      completed = true;
      return result.length === 1 ? result[0] : result.length ? result : undefined;
    } finally {
      if (!completed) {
        for (const value of result) if (value instanceof Uint8Array) value.fill(0);
        for (const { ptr, type } of outputs) if (type === 'signingHandle') {
          const handle = new DataView(native.HEAPU8.buffer).getUint32(ptr, true);
          if (handle) free('digital_signature_key_free', handle);
        }
      }
      for (const { ptr, type } of outputs) if (type === 'bytes') {
        const view = new DataView(native.HEAPU8.buffer);
        const data = view.getUint32(ptr, true), size = view.getUint32(ptr + 4, true);
        if (data && data < native.HEAPU8.length) {
          if (size <= native.HEAPU8.length - data) native.HEAPU8.fill(0, data, data + size);
          native._freeBuffer(data);
        }
      }
      for (const [ptr, size] of allocations) { native.HEAPU8.fill(0, ptr, ptr + size); native._free(ptr); }
    }
  }
  const outBytes = () => output('bytes');
  function free(name, handle) { native.ccall(name, null, ['number'], [handle]); }
  class SignatureKey {
    #handle; #public; #algorithm;
    constructor(handle, pk, id) { this.#handle = handle; this.#public = pk; this.#algorithm = id; signatureKeys.add(this); }
    get publicKey() { this.#open(); return this.#public.slice(); }
    get native() { return native; }
    get algorithm() { this.#open(); return this.#algorithm; }
    #open() { if (!this.#handle) throw new Error('SignatureKey is closed'); return this.#handle; }
    close() { if (this.#handle) { free('digital_signature_key_free', this.#handle); this.#handle = 0; } }
    exportKey() { return call('digital_signature_export_key', [this.#open(), outBytes()]); }
    exportPkcs8({ password } = {}) {
      return call('digital_signature_export_pkcs8', [this.#open(), bytes(password ?? empty()), Number(password !== undefined && password !== null), outBytes()]);
    }
    exportPkcs12(certificate, { password, certificates = [], macIterations = 600000 } = {}) {
      if (!Number.isInteger(macIterations) || macIterations < 1 || macIterations > 1000000)
        throw new RangeError('macIterations must be an integer in 1..1000000');
      return call('digital_signature_export_pkcs12_with_mac_iterations',
        [this.#open(), bytes(certificate), chain(certificates), bytes(password), macIterations, outBytes()]);
    }
    sign(message, { context = empty() } = {}) { return call('digital_signature_sign', [this.#open(), bytes(message), bytes(context), outBytes()]); }
    csr(subject) { return call('signature_csr_create', [this.#open(), subject, outBytes()]); }
    verify(options) { this.#open(); return api.verify(options); }
    verifyDocument(options) { this.#open(); return api.verifyDocument(options); }
    verifyPdf(options) { this.#open(); return api.verifyPdf(options); }
    documentCertificate(document, options) { this.#open(); return api.documentCertificate(document, options); }
    pdfCertificate(pdf, options) { this.#open(); return api.pdfCertificate(pdf, options); }
    verifyCsr(options) { this.#open(); return api.verifyCsr(options); }
    verifyCertificateChain(options) { this.#open(); return api.verifyCertificateChain(options); }
    checkCertificateCrl(options) { this.#open(); return api.checkCertificateCrl(options); }
    verifyCertificateChainWithCrls(options) { this.#open(); return api.verifyCertificateChainWithCrls(options); }
    verifyCiphertext(options) { this.#open(); return api.verifyCiphertext(options); }
    issueCertificate({ subject, notBefore, notAfter, isCa = false, subjectPublicKey = this.publicKey,
      subjectAlgorithm = this.algorithm, issuerCertificate = empty() }) {
      return call('signature_certificate_issue', [this.#open(), algorithm(subjectAlgorithm), bytes(subjectPublicKey), subject,
        seconds(notBefore), seconds(notAfter), Number(isCa), bytes(issuerCertificate), outBytes()]);
    }
    signPdf(pdf, certificate, { certificates = [] } = {}) {
      return this.signDocument(pdf,certificate,{certificates,format:DocumentFormat.PDF});
    }
    signDocument(document,certificate,{format=DocumentFormat.PDF,certificates=[]}={}) {
      return call('document_signature_sign',[formatId(format),this.#open(),bytes(certificate),chain(certificates),bytes(document),outBytes()]);
    }
    encryptAndSignDocument({ document, pdf, format=DocumentFormat.PDF, certificate, abePublicKey, policy, scheme = 0, aesKeyBits = 256, certificates = [] }) {
      return call('hybrid_cpabe_encryptBuffer_and_sign_document_with_params', [formatId(format),this.#open(), bytes(certificate), chain(certificates), bytes(abePublicKey), scheme,
        aesKeyBits, bytes(document??pdf), policy, outBytes()]);
    }
    encryptAndSignFile({publicKeyFile,certificateFile,documentFile,policy,outputFile,format=DocumentFormat.PDF,scheme=0,aesKeyBits=256}) {
      call('hybrid_cpabe_encrypt_and_sign_document_with_params',[publicKeyFile,this.#open(),certificateFile,documentFile,policy,outputFile,formatId(format),scheme,aesKeyBits]);
    }
    signCiphertext(ciphertext, { metadata = empty() } = {}) {
      return call('hybrid_cpabe_signBuffer_ciphertext', [this.#open(), bytes(ciphertext), bytes(metadata), outBytes()]);
    }
    countersignDocument({ ciphertext, userCertificate, serverCertificate, abeUserKey, abePublicKey,
      policy, format=DocumentFormat.PDF,scheme = 0, aesKeyBits = 256, certificates = [], at }) {
      return call('hybrid_cpabe_countersignBuffer_document_with_params', [formatId(format),this.#open(), bytes(serverCertificate), chain(certificates), bytes(abeUserKey),
        bytes(ciphertext), bytes(userCertificate), seconds(at), bytes(abePublicKey), scheme, aesKeyBits, policy, outBytes()]);
    }
    updateDetached({ document,pdf,format=DocumentFormat.PDF,oldSignature, oldPublicKey, oldAlgorithm, newCertificate, oldContext = empty() }) {
      return call('hybrid_cpabe_updateBuffer_signature_document_from_detached', [formatId(format),this.#open(), bytes(newCertificate), bytes(document??pdf), algorithm(oldAlgorithm),
        bytes(oldPublicKey), bytes(oldSignature), bytes(oldContext), outBytes()]);
    }
    updateLegacyCiphertext({ ciphertext, abeUserKey, oldVerificationKey, newCertificate,format=DocumentFormat.PDF }) {
      return call('hybrid_cpabe_updateBuffer_signature_document_from_ciphertext', [formatId(format),this.#open(), bytes(newCertificate), bytes(abeUserKey),
        bytes(oldVerificationKey), bytes(ciphertext), outBytes()]);
    }
    updateLegacyFile({certificateFile,abePrivateKeyFile,oldVerifyKeyFile,ciphertextFile,outputFile,format=DocumentFormat.PDF}) {
      call('hybrid_cpabe_update_signature_document_from_ciphertext',[this.#open(),certificateFile,abePrivateKeyFile,oldVerifyKeyFile,ciphertextFile,outputFile,formatId(format)]);
    }
  }
  const UserProfile = createNativeUserProfile({ call, free, output, outBytes, bytes,
    chain, seconds, indexValue, formatId });
  function verifyDocument({document,pdf,format=DocumentFormat.PDF,expectedCertificate,index=0,at,requireCurrentRevision=true}) {
    return call('document_signature_verify',[formatId(format),bytes(document??pdf),indexValue(index),bytes(expectedCertificate),seconds(at),Number(requireCurrentRevision),output('int')]);
  }
  function decryptAndVerifyDocument({abeUserKey,ciphertext,expectedCertificate,format=DocumentFormat.PDF,index=0,at,requireCurrentRevision=true}) {
    return call('hybrid_cpabe_decryptBuffer_and_verify_document',[formatId(format),bytes(abeUserKey),bytes(ciphertext),bytes(expectedCertificate),indexValue(index),seconds(at),Number(requireCurrentRevision),outBytes()]);
  }
  const api = Object.freeze({
    keygenWithSigning({ masterSecretKey, attributes, scheme = 0, algorithm: id = 87 }) {
      id = algorithm(id);
      const [secretKey, pk, handle] = call('hybrid_cpabe_genkeyBuffer_with_signing',
        [bytes(masterSecretKey), attributes, outBytes(), outBytes(), output('signingHandle'), scheme, id]);
      return ownedUserKeys(secretKey, pk, handle, id);
    },
    createUserKeys({ secretKey, algorithm: id = 87 }) {
      id = algorithm(id);
      const [copy, pk, handle] = call('hybrid_cpabe_createUserKeysBuffer_with_signing',
        [bytes(secretKey), outBytes(), outBytes(), output('signingHandle'), id]);
      return ownedUserKeys(copy, pk, handle, id);
    },
    generateKey({ algorithm: id = 87 } = {}) {
      const [pk, handle] = call('digital_signature_generate_keypair', [algorithm(id), outBytes(), output('handle')]);
      return new SignatureKey(handle, pk, id);
    },
    importKey(encoded) {
      const handle = call('digital_signature_import_key', [bytes(encoded), output('handle')]);
      try { const [id, pk] = call('digital_signature_key_public', [handle, output('int'), outBytes()]); return new SignatureKey(handle, pk, id); }
      catch (error) { free('digital_signature_key_free', handle); throw error; }
    },
    importPkcs8(encoded, { password = empty() } = {}) {
      const handle = call('digital_signature_import_pkcs8', [bytes(encoded), bytes(password), output('signingHandle')]);
      return adoptKey(handle);
    },
    importPkcs12(encoded, { password } = {}) {
      const [handle, certificate, encodedChain] = call('digital_signature_import_pkcs12',
        [bytes(encoded), bytes(password), output('signingHandle'), outBytes(), outBytes()]);
      let certificates;
      try {
        certificates = splitCertificates(encodedChain);
      } catch (error) {
        free('digital_signature_key_free', handle);
        throw error;
      }
      return { key: adoptKey(handle), certificate, certificates };
    },
    importMlDsa({ publicKey, secretKey, parameterSet = 87 }) {
      const handle = call('digital_signature_import_ml_dsa', [parameterSet, bytes(publicKey), bytes(secretKey), output('handle')]);
      return new SignatureKey(handle, publicKey.slice(), parameterSet);
    },
    createUserProfile({ directory, abeUserKey, algorithm: id = 87 }) {
      call('user_profile_create', [directory, bytes(abeUserKey), algorithm(id)]);
      return new UserProfile(call('user_profile_load', [directory, output('handle')]));
    },
    loadUserProfile(directory) { return new UserProfile(call('user_profile_load', [directory, output('handle')])); },
    verify({ message, signature, publicKey, algorithm: id, context = empty() }) {
      try { call('digital_signature_verify', [algorithm(id), bytes(message), bytes(context), bytes(signature), bytes(publicKey)]); return true; }
      catch (error) { if (error.code === -9) return false; throw error; }
    },
    verifyCsr({ csr, expectedPublicKey, algorithm: id }) {
      call('signature_csr_verify', [bytes(csr), algorithm(id), bytes(expectedPublicKey)]);
    },
    verifyDocument,
    verifyPdf(options) {
      return verifyDocument({...options,format:DocumentFormat.PDF});
    },
    pdfCertificate(pdf, { index = 0 } = {}) { return call('document_signature_certificate', [DocumentFormat.PDF,bytes(pdf), indexValue(index), outBytes()]); },
    documentCertificate(document,{format=DocumentFormat.PDF,index=0}={}) {return call('document_signature_certificate',[formatId(format),bytes(document),indexValue(index),outBytes()]);},
    verifyCertificateChain({ leaf, anchor, intermediates = [], at }) {
      call('signature_certificate_verify_chain', [bytes(leaf), chain(intermediates), bytes(anchor), seconds(at)]);
    },
    checkCertificateCrl({ certificate, issuer, crl = empty(), at }) {
      return call('signature_certificate_check_crl', [bytes(certificate), bytes(issuer), bytes(crl), seconds(at), output('int')]);
    },
    verifyCertificateChainWithCrls({ leaf, anchor, intermediates = [], crls, at }) {
      return call('signature_certificate_verify_chain_with_crls',
        [bytes(leaf), chain(intermediates), bytes(anchor), chain(crls, 17), seconds(at), output('int')]);
    },
    verifyCiphertext({ envelope, serverPublicKey, algorithm: id, expectedMetadata = empty() }) {
      return call('hybrid_cpabe_verifyBuffer_ciphertext', [algorithm(id), bytes(serverPublicKey), bytes(envelope), bytes(expectedMetadata), outBytes()]);
    },
    decryptAndVerifyDocument,
    decryptPdf(options) {return decryptAndVerifyDocument({...options,format:DocumentFormat.PDF});},
    decryptAndVerifyFile({privateKeyFile,certificateFile,ciphertextFile,outputFile,format=DocumentFormat.PDF,index=0,at,requireCurrentRevision=true}) {
      call('hybrid_cpabe_decrypt_and_verify_document',[privateKeyFile,certificateFile,ciphertextFile,outputFile,formatId(format),indexValue(index),seconds(at),Number(requireCurrentRevision)]);
    },
  });
  return api;

  function adoptKey(handle) {
    try {
      const [id, pk] = call('digital_signature_key_public', [handle, output('int'), outBytes()]);
      return new SignatureKey(handle, pk, id);
    } catch (error) { free('digital_signature_key_free', handle); throw error; }
  }

  function ownedUserKeys(secretKey, pk, handle, id) {
    let signer;
    try {
      signer = new SignatureKey(handle, pk, id);
      return Object.freeze({ secretKey, signer,
        get publicKey() { return signer.publicKey; }, close() { signer.close(); } });
    } catch (error) {
      secretKey.fill(0);
      if (signer) signer.close(); else free('digital_signature_key_free', handle);
      throw error;
    }
  }
}
