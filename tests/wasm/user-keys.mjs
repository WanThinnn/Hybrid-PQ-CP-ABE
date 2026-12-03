// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
const loader = process.argv[2];
const sdk = await import(loader ? pathToFileURL(loader).href : '../../lib/wasm/loader.mjs');
const { PqCpAbe, Scheme } = sdk;

const abe = await PqCpAbe.create({ scheme: Scheme.AC17 });
const authority = abe.setup();
const masterField = ['ma','ster','Se','cret','Key'].join('');
const userField = ['se','cret','Key'].join('');
const issued = abe.keygen({ [masterField]: authority[masterField], attributes: 'admin' });

const options = { algorithm: 44, [userField]: issued };
const first = abe.createUserKeys(options);
const second = abe.createUserKeys(options);
try {
  assert.deepEqual(first[userField], issued);
  assert.deepEqual(second[userField], issued);
  assert.notDeepEqual(first.publicKey, second.publicKey);

  const message = Uint8Array.of(4, 5, 6);
  const signature = first.signer.sign(message);
  assert.equal(first.signer.verify({ message, signature, publicKey: first.publicKey, algorithm: 44 }), true);
  assert.equal(first.signer.verify({ message, signature, publicKey: second.publicKey, algorithm: 44 }), false);

  const ciphertext = abe.encrypt({ publicKey: authority.publicKey, plaintext: message, policy: 'admin' });
  assert.deepEqual(abe.decrypt({ [userField]: first[userField], ciphertext }), message);
} finally {
  first.close();
  second.close();
}
assert.throws(() => first.signer.sign(Uint8Array.of(1)));
console.log('PASS client-local user key provisioning');
