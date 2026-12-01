// SPDX-License-Identifier: Apache-2.0
// Run against a newly built runtime; no network is used.
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
const loader = process.argv[2] ? pathToFileURL(process.argv[2]).href : '../../lib/wasm/loader.mjs';
const { createPqCpAbe, SignatureKey } = await import(loader);
const sdk = await createPqCpAbe();
const password = new TextEncoder().encode('strongPassword1234');
const unicodePassword = new TextEncoder().encode('p\u00e4ss-\u{1f512}');
const message = Uint8Array.of(1, 2, 3);
const now = Math.floor(Date.now() / 1000);
for (const algorithm of [0, 1, 2, 3, 44, 65, 87]) {
  const key = sdk.signatures.generateKey({ algorithm });
  try {
    assert.equal(key.exportKey()[0], 0x30);
    for (const pass of [undefined, new Uint8Array(), password]) {
      const encoded = key.exportPkcs8({ password: pass });
      const imported = sdk.signatures.importPkcs8(encoded, { password: pass });
      try {
        assert.deepEqual(imported.publicKey, key.publicKey);
        assert.equal(sdk.signatures.verify({ message, signature: imported.sign(message), publicKey: key.publicKey, algorithm }), true);
      } finally { imported.close(); }
      if (pass !== undefined) assert.throws(() => sdk.signatures.importPkcs8(encoded, { password: Uint8Array.of(0xff) }));
    }
    const certificate = key.issueCertificate({ subject: 'CN=PFX', notBefore: now - 60, notAfter: now + 3600 });
    const pfx = key.exportPkcs12(certificate, { password });
    const unicodePfx = key.exportPkcs12(certificate, { password: unicodePassword, macIterations: 700000 });
    const unicodeIdentity = sdk.signatures.importPkcs12(unicodePfx, { password: unicodePassword });
    try { assert.deepEqual(unicodeIdentity.key.publicKey, key.publicKey); } finally { unicodeIdentity.key.close(); }
    for (const macIterations of [0, -1, 1000001, 1.5])
      assert.throws(() => key.exportPkcs12(certificate, { password, macIterations }));
    const identity = sdk.signatures.importPkcs12(pfx, { password });
    try {
      assert.deepEqual(identity.key.publicKey, key.publicKey);
      assert.deepEqual(identity.certificate, certificate);
      assert.deepEqual(identity.certificates, []);
    } finally { identity.key.close(); }
    assert.throws(() => sdk.signatures.importPkcs12(pfx, { password: Uint8Array.of(1) }));
    const changed = pfx.slice(); changed[Math.floor(changed.length / 2)] ^= 1;
    assert.throws(() => sdk.signatures.importPkcs12(changed, { password }));
    const facade = await SignatureKey.fromPkcs8(key.exportKey(), { native: sdk.native });
    facade.close();
    const bundle = await SignatureKey.fromPkcs12(pfx, { password, native: sdk.native });
    try { assert.deepEqual(bundle.key.publicKey, key.publicKey); } finally { bundle.key.close(); }
  } finally { key.close(); }
}
console.log('PASS PKCS#8/PFX exchange, seven algorithms, passwords, tampering and owned facades');
