// SPDX-License-Identifier: Apache-2.0
import { DocumentFormat } from '../models/enums.mjs';

// The shared marshaler owns allocations; profiles own only their native handle.
export function createNativeUserProfile({ call, free, output, outBytes, bytes,
                                         chain, seconds, indexValue, formatId }) {
return class UserProfile {
    #handle;
    constructor(handle) { this.#handle = handle; }
    #open() { if (!this.#handle) throw new Error('UserProfile is closed'); return this.#handle; }
    close() { if (this.#handle) { free('user_profile_free', this.#handle); this.#handle = 0; } }
    get publicKey() { return call('user_profile_public_key', [this.#open(), output('int'), outBytes()])[1]; }
    get algorithm() { return call('user_profile_public_key', [this.#open(), output('int'), outBytes()])[0]; }
    sign(message, { context = new Uint8Array() } = {}) { return call('user_profile_sign', [this.#open(), bytes(message), bytes(context), outBytes()]); }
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
  };
}
