// SPDX-License-Identifier: Apache-2.0
import { PqCpAbe, SignatureKey, UserProfile, Scheme, SignatureAlgorithm } from '../../bindings/wasm/loader.mjs';

const abe = await PqCpAbe.create({ scheme: Scheme.AC17 });
const authority = abe.setupWithSigning();
const user = abe.keygenWithSigning({ masterSecretKey: authority.masterSecretKey, attributes: 'admin',
  algorithm: SignatureAlgorithm.ML_DSA_87 });
const cert = user.signer.issueCertificate({ subject: 'CN=Test', notBefore: 1, notAfter: 2 });
const ciphertext = abe.encryptAndSignDocument({ publicKey: authority.publicKey, document: new Uint8Array(),
  policy: 'admin', signer: user.signer, certificate: cert });
const document = abe.decryptAndVerifyDocument({ secretKey: user.secretKey, ciphertext, expectedCertificate: cert });
const verifier = await SignatureKey.create({ native: abe.native, verificationOnly: true });
verifier.verifyDocument({ document, expectedCertificate: cert });
const loaded = await SignatureKey.fromEncoded(user.signer.exportKey(), { native: abe.native });
abe.encryptAndSignDocumentFile({ signer: loaded, publicKeyFile: '/pk', certificateFile: '/cert',
  documentFile: '/pdf', policy: 'admin', outputFile: '/ct' });
const profile = await UserProfile.create({ native: abe.native, directory: '/user', abeUserKey: user.secretKey });
profile.close(); loaded.close(); verifier.close(); user.close();
