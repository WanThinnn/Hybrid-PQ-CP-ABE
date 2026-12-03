// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const loader = process.argv[2] ? pathToFileURL(process.argv[2]).href : '../../lib/wasm/loader.mjs';
const { createPqCpAbe } = await import(loader);
const sdk = await createPqCpAbe();
const api = sdk.signatures;
const pdf = new Uint8Array(readFileSync(new URL('../../vendor/pqc-underskrift/tests/fixtures/sample.pdf', import.meta.url)));
const now = Math.floor(Date.now()/1000);
const certificateOptions = { subject: 'CN=WASM Test', notBefore: now-60, notAfter: now+86400 };
const interoperability = [];
for (const algorithm of [0,1,2,3,44,65,87]) {
  const key = api.generateKey({ algorithm });
  try {
    const csr = key.csr('CN=WASM CSR');
    api.verifyCsr({ csr, expectedPublicKey: key.publicKey, algorithm });
    const reloaded = api.importKey(key.exportKey());
    try {
      assert.deepEqual(reloaded.publicKey, key.publicKey);
      assert.equal(api.verify({ message: Uint8Array.of(1,2,3), signature: reloaded.sign(Uint8Array.of(1,2,3)),
        publicKey: key.publicKey, algorithm }), true);
    } finally { reloaded.close(); }
    const certificate = key.issueCertificate(certificateOptions);
    const signed = key.signPdf(pdf,certificate);
    assert.equal(api.verifyPdf({ pdf: signed, expectedCertificate: certificate }), algorithm);
    assert.deepEqual(api.pdfCertificate(signed),certificate);
    const changed = signed.slice(); changed[20] ^= 1;
    assert.throws(() => api.verifyPdf({ pdf: changed, expectedCertificate: certificate }));
    assert.throws(() => api.verifyPdf({ pdf: signed, expectedCertificate: certificate, at: now+86401 }));
    const migrated = key.updateDetached({ pdf, oldSignature: key.sign(pdf), oldPublicKey: key.publicKey,
      oldAlgorithm: algorithm, newCertificate: certificate });
    assert.equal(api.verifyPdf({ pdf: migrated, expectedCertificate: certificate }),algorithm);
    interoperability.push({ algorithm, certificate: Buffer.from(certificate).toString('base64'), pdf: Buffer.from(signed).toString('base64') });
  } finally { key.close(); }
  assert.throws(() => key.sign(pdf));
}
const authority = sdk.setupWithSigning({ scheme: 0, mlDsaParameterSet: 44 });
const abeUserKey = sdk.generateSecretKey({ masterSecretKey: authority.masterSecretKey, attributes:'admin',scheme:0 });
const decode = value => new Uint8Array(Buffer.from(new TextDecoder().decode(value),'base64'));
const server = api.importMlDsa({ publicKey:decode(authority.verificationKey),secretKey:decode(authority.signingKey),parameterSet:44 });
const user = api.createUserProfile({ directory:'/pdf-user', abeUserKey,algorithm:1 });
try {
  const userCert = user.certificate(certificateOptions);
  api.verifyCsr({ csr:user.csr('CN=User'),expectedPublicKey:user.publicKey,algorithm:user.algorithm });
  const encrypted = user.encryptAndSignDocument({ pdf,certificate:userCert,abePublicKey:authority.publicKey,policy:'admin' });
  const recovered = user.decryptPdf(encrypted,userCert);
  assert.equal(api.verifyPdf({ pdf:recovered,expectedCertificate:userCert }),1);
  const metadata = new TextEncoder().encode('request-1');
  const envelope = server.signCiphertext(encrypted,{ metadata });
  assert.deepEqual(api.verifyCiphertext({ envelope,serverPublicKey:server.publicKey,algorithm:44,expectedMetadata:metadata }),encrypted);
  assert.throws(() => api.verifyCiphertext({ envelope,serverPublicKey:server.publicKey,algorithm:44,expectedMetadata:empty() }));
  const serverCert = server.issueCertificate(certificateOptions);
  const updated = server.countersignDocument({ ciphertext:encrypted,userCertificate:userCert,serverCertificate:serverCert,
    abeUserKey,abePublicKey:authority.publicKey,policy:'admin' });
  const final = api.decryptPdf({ abeUserKey,ciphertext:updated,expectedCertificate:serverCert,index:1 });
  assert.equal(api.verifyPdf({ pdf:final,expectedCertificate:userCert,requireCurrentRevision:false }),1);
  assert.equal(api.verifyPdf({ pdf:final,expectedCertificate:serverCert,index:1 }),44);
  const old = sdk.encryptAndSign({ publicKey:authority.publicKey,signingKey:authority.signingKey,plaintext:pdf,
    policy:'admin',scheme:0,mlDsaParameterSet:44 });
  const migrated = server.updateLegacyCiphertext({ ciphertext:old,abeUserKey,oldVerificationKey:authority.verificationKey,newCertificate:serverCert });
  assert.equal(api.verifyPdf({ pdf:migrated,expectedCertificate:serverCert }),44);
} finally { user.close(); server.close(); }
const root=api.generateKey({algorithm:1}), leaf=api.generateKey({algorithm:87});
try {
  const anchor=root.issueCertificate({...certificateOptions,isCa:true});
  const cert=root.issueCertificate({...certificateOptions,subjectPublicKey:leaf.publicKey,subjectAlgorithm:87,issuerCertificate:anchor});
  api.verifyCertificateChain({leaf:cert,anchor});
  const signed=leaf.signPdf(pdf,cert,{certificates:[anchor]});
  assert.equal(api.verifyPdf({pdf:signed,expectedCertificate:cert}),87);
} finally { root.close(); leaf.close(); }
const nativeFile = new URL('../../build/tmp/pdf-signature-native.json',import.meta.url);
const requireNativeInterop = process.env.HCPABE_REQUIRE_NATIVE_INTEROP === '1';
let nativeInterop = false;
if(existsSync(nativeFile)) {
  const fixture = JSON.parse(readFileSync(nativeFile,'utf8'));
  const version = sdk.getVersion();
  const algorithms = fixture?.records?.map(entry => entry.algorithm);
  const expectedAlgorithms = [0,1,2,3,44,65,87];
  const compatible = fixture?.version === version && fixture?.producer === 'native' &&
    Array.isArray(fixture.records) && JSON.stringify(algorithms) === JSON.stringify(expectedAlgorithms);
  if(compatible) {
    for(const entry of fixture.records) {
      assert.equal(api.verifyPdf({pdf:new Uint8Array(Buffer.from(entry.pdf,'base64')),
        expectedCertificate:new Uint8Array(Buffer.from(entry.certificate,'base64'))}),entry.algorithm);
    }
    nativeInterop = true;
  } else if(requireNativeInterop) {
    throw new Error(`Native interoperability fixture is missing, stale, or incomplete for ${version}`);
  } else {
    console.log(`SKIP stale native interchange fixture: expected native/${version}`);
  }
} else if(requireNativeInterop) {
  throw new Error('Native interoperability fixture is required but missing');
}
mkdirSync(new URL('../../build/tmp/', import.meta.url), { recursive: true });
writeFileSync(new URL('../../build/tmp/pdf-signature-wasm.json',import.meta.url),JSON.stringify({
  version:sdk.getVersion(),producer:'wasm',records:interoperability,
}));
console.log(`PASS WASM signatures: seven algorithms, CSR, PDF, profiles, both server modes, migration and trust; native interoperability ${nativeInterop ? 'PASS' : 'SKIPPED'}`);
function empty(){return new Uint8Array();}
