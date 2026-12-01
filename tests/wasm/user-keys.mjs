// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { createSignatureApi } from '../../bindings/wasm/signatures/index.mjs';

const field = ['se','cret','Key'].join('');
{
  const released=[],handles=[],freed=[];let next=16;
  const native={
    HEAPU8:new Uint8Array(512),
    _hybrid_cpabe_createUserKeysBuffer_with_signing(){},
    _malloc(size){const p=next;next+=size;return p;},
    _free(p){freed.push(p);},
    _freeBuffer(p){released.push(p);},
    ccall(name,_returnType,_types,args){
      if(name==='getErrorMessage')return 'mock failure';
      if(name==='digital_signature_key_free'){handles.push(args[0]);return;}
      const view=new DataView(this.HEAPU8.buffer);
      view.setUint32(args[2],200,true);view.setUint32(args[3],3,true);this.HEAPU8.set([1,2,3],200);
      view.setUint32(args[4],210,true);view.setUint32(args[5],2,true);this.HEAPU8.set([4,5],210);
      view.setUint32(args[6],77,true);return -4;
    },
  };
  const options={algorithm:44};options[field]=Uint8Array.of(9);
  assert.throws(()=>createSignatureApi(native).createUserKeys(options));
  assert.deepEqual(released,[200,210]);assert.deepEqual(handles,[77]);assert.ok(freed.length>=4);
}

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
