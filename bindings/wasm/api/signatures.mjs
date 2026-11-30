// SPDX-License-Identifier: Apache-2.0
import { AbeError } from '../utils/errors.mjs';
import { SignatureAlgorithm, DocumentFormat } from '../models/enums.mjs';

const output = type => ({ output: type });
const chain = values => ({ chain: values });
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
    const allocations = [], outputs = [], args = [], types = [];
    const add = (value, type = 'number') => { args.push(value); types.push(type); };
    const allocate = size => {
      const ptr = native._malloc(Math.max(1, size));
      if (!ptr) throw new AbeError(-6, name, 'WASM allocation failed');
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
          if (!Array.isArray(value.chain) || value.chain.length > 16) throw new RangeError('Invalid certificate chain');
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
          add(value, 'string');
        } else if (value === null) add(0);
        else if (typeof value === 'number' && Number.isSafeInteger(value)) add(value);
        else throw new TypeError('Invalid native argument');
      }
      const status = native.ccall(name, 'number', types, args);
      if (status) throw new AbeError(status, name, native.ccall('getErrorMessage', 'string', ['number'], [status]));
      const view = new DataView(native.HEAPU8.buffer);
      const result = outputs.map(({ ptr, type }) => {
        if (type !== 'bytes') return type === 'int' ? view.getInt32(ptr, true) : view.getUint32(ptr, true);
        const data = view.getUint32(ptr, true), size = view.getUint32(ptr + 4, true);
        return native.HEAPU8.slice(data, data + size);
      });
      return result.length === 1 ? result[0] : result.length ? result : undefined;
    } finally {
      for (const { ptr, type } of outputs) if (type === 'bytes') {
        const view = new DataView(native.HEAPU8.buffer);
        const data = view.getUint32(ptr, true), size = view.getUint32(ptr + 4, true);
        if (data) { native.HEAPU8.fill(0, data, data + size); native._freeBuffer(data); }
      }
      for (const [ptr, size] of allocations) { native.HEAPU8.fill(0, ptr, ptr + size); native._free(ptr); }
    }
  }
  const outBytes = () => output('bytes');
  function free(name, handle) { native.ccall(name, null, ['number'], [handle]); }
  class SignatureKey {
    #handle; #public; #algorithm;
    constructor(handle, pk, id) { this.#handle = handle; this.#public = pk; this.#algorithm = id; }
    get publicKey() { this.#open(); return this.#public.slice(); }
    get algorithm() { this.#open(); return this.#algorithm; }
    #open() { if (!this.#handle) throw new Error('SignatureKey is closed'); return this.#handle; }
    close() { if (this.#handle) { free('digital_signature_key_free', this.#handle); this.#handle = 0; } }
    exportKey() { return call('digital_signature_export_key', [this.#open(), outBytes()]); }
    sign(message, { context = empty() } = {}) { return call('digital_signature_sign', [this.#open(), bytes(message), bytes(context), outBytes()]); }
    csr(subject) { return call('signature_csr_create', [this.#open(), subject, outBytes()]); }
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
  class UserProfile {
    #handle;
    constructor(handle) { this.#handle = handle; }
    #open() { if (!this.#handle) throw new Error('UserProfile is closed'); return this.#handle; }
    close() { if (this.#handle) { free('user_profile_free', this.#handle); this.#handle = 0; } }
    get publicKey() { return call('user_profile_public_key', [this.#open(), output('int'), outBytes()])[1]; }
    get algorithm() { return call('user_profile_public_key', [this.#open(), output('int'), outBytes()])[0]; }
    sign(message, { context = empty() } = {}) { return call('user_profile_sign', [this.#open(), bytes(message), bytes(context), outBytes()]); }
    decrypt(ciphertext) { return call('user_profile_decrypt', [this.#open(), bytes(ciphertext), outBytes()]); }
    decryptAndVerify(ciphertext, serverPublicKey) {
      return call('user_profile_decrypt_and_verify', [this.#open(), bytes(serverPublicKey), bytes(ciphertext), outBytes()]);
    }
    certificate({ subject, notBefore, notAfter, isCa = false }) {
      return call('user_profile_certificate', [this.#open(), subject, seconds(notBefore), seconds(notAfter), Number(isCa), outBytes()]);
    }
    csr(subject) { return call('user_profile_csr', [this.#open(), subject, outBytes()]); }
    signPdf(pdf, certificate, { certificates = [] } = {}) {
      return this.signDocument(pdf,certificate,{certificates,format:DocumentFormat.PDF});
    }
    signDocument(document,certificate,{format=DocumentFormat.PDF,certificates=[]}={}) {
      return call('user_profile_sign_document',[formatId(format),this.#open(),bytes(certificate),chain(certificates),bytes(document),outBytes()]);
    }
    encryptAndSignDocument({ document,pdf,format=DocumentFormat.PDF,certificate, abePublicKey, policy, scheme = 0, aesKeyBits = 256, certificates = [] }) {
      return call('user_profile_encryptBuffer_and_sign_document_with_params', [formatId(format),this.#open(), bytes(certificate), chain(certificates), bytes(abePublicKey), scheme,
        aesKeyBits, bytes(document??pdf), policy, outBytes()]);
    }
    decryptPdf(ciphertext, expectedCertificate, { index = 0, at, requireCurrentRevision = true } = {}) {
      return this.decryptAndVerifyDocument(ciphertext,expectedCertificate,{index,at,requireCurrentRevision,format:DocumentFormat.PDF});
    }
    decryptAndVerifyDocument(ciphertext,expectedCertificate,{format=DocumentFormat.PDF,index=0,at,requireCurrentRevision=true}={}) {
      return call('user_profile_decryptBuffer_and_verify_document', [formatId(format),this.#open(), bytes(ciphertext), bytes(expectedCertificate), indexValue(index), seconds(at),
        Number(requireCurrentRevision), outBytes()]);
    }
  }
  function verifyDocument({document,pdf,format=DocumentFormat.PDF,expectedCertificate,index=0,at,requireCurrentRevision=true}) {
    return call('document_signature_verify',[formatId(format),bytes(document??pdf),indexValue(index),bytes(expectedCertificate),seconds(at),Number(requireCurrentRevision),output('int')]);
  }
  function decryptAndVerifyDocument({abeUserKey,ciphertext,expectedCertificate,format=DocumentFormat.PDF,index=0,at,requireCurrentRevision=true}) {
    return call('hybrid_cpabe_decryptBuffer_and_verify_document',[formatId(format),bytes(abeUserKey),bytes(ciphertext),bytes(expectedCertificate),indexValue(index),seconds(at),Number(requireCurrentRevision),outBytes()]);
  }
  return Object.freeze({
    generateKey({ algorithm: id = 87 } = {}) {
      const [pk, handle] = call('digital_signature_generate_keypair', [algorithm(id), outBytes(), output('handle')]);
      return new SignatureKey(handle, pk, id);
    },
    importKey(encoded) {
      const handle = call('digital_signature_import_key', [bytes(encoded), output('handle')]);
      try { const [id, pk] = call('digital_signature_key_public', [handle, output('int'), outBytes()]); return new SignatureKey(handle, pk, id); }
      catch (error) { free('digital_signature_key_free', handle); throw error; }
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
    verifyCiphertext({ envelope, serverPublicKey, algorithm: id, expectedMetadata = empty() }) {
      return call('hybrid_cpabe_verifyBuffer_ciphertext', [algorithm(id), bytes(serverPublicKey), bytes(envelope), bytes(expectedMetadata), outBytes()]);
    },
    decryptAndVerifyDocument,
    decryptPdf(options) {return decryptAndVerifyDocument({...options,format:DocumentFormat.PDF});},
    decryptAndVerifyFile({privateKeyFile,certificateFile,ciphertextFile,outputFile,format=DocumentFormat.PDF,index=0,at,requireCurrentRevision=true}) {
      call('hybrid_cpabe_decrypt_and_verify_document',[privateKeyFile,certificateFile,ciphertextFile,outputFile,formatId(format),indexValue(index),seconds(at),Number(requireCurrentRevision)]);
    },
  });
}
