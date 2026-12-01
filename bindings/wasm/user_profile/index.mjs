// SPDX-License-Identifier: Apache-2.0
import createNative from '../runtime/native.mjs';
import { createSignatureApi } from '../signatures/index.mjs';

export class UserProfile {
  #profile;
  constructor(native, directory, profile) {
    this.#profile = profile ?? createSignatureApi(native).loadUserProfile(directory);
  }
  static async create({ native, moduleOptions = {}, ...options }) {
    native ??= await createNative(moduleOptions);
    return new this(native, options.directory, createSignatureApi(native).createUserProfile(options));
  }
  static async load(directory, { native, moduleOptions = {} } = {}) {
    return new this(native ?? await createNative(moduleOptions), directory);
  }
  get publicKey() { return this.#profile.publicKey; }
  get algorithm() { return this.#profile.algorithm; }
  close() { this.#profile.close(); }
  sign(message, options) { return this.#profile.sign(message, options); }
  decrypt(ciphertext) { return this.#profile.decrypt(ciphertext); }
  decryptAndVerify(ciphertext, publicKey) { return this.#profile.decryptAndVerify(ciphertext, publicKey); }
  certificate(options) { return this.#profile.certificate(options); }
  csr(subject) { return this.#profile.csr(subject); }
  signDocument(document, certificate, options) { return this.#profile.signDocument(document, certificate, options); }
  signPdf(pdf, certificate, options) { return this.#profile.signPdf(pdf, certificate, options); }
  encryptAndSignDocument(options) { return this.#profile.encryptAndSignDocument(options); }
  decryptAndVerifyDocument(ciphertext, certificate, options) { return this.#profile.decryptAndVerifyDocument(ciphertext, certificate, options); }
  decryptPdf(ciphertext, certificate, options) { return this.#profile.decryptPdf(ciphertext, certificate, options); }
}

