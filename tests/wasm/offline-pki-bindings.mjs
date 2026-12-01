// SPDX-License-Identifier: Apache-2.0
// Source-only ABI/ownership checks. Does not require or build a WASM binary.
import assert from 'node:assert/strict';
import { createSignatureApi } from '../../bindings/wasm/signatures/index.mjs';

const arity = {
  digital_signature_import_pkcs8: 5,
  digital_signature_export_pkcs8: 6,
  digital_signature_import_pkcs12: 9,
  digital_signature_export_pkcs12: 10,
  digital_signature_export_pkcs12_with_mac_iterations: 11,
  digital_signature_key_public: 4,
  signature_certificate_check_crl: 8,
  signature_certificate_verify_chain_with_crls: 12,
};
const calls = [], freed = [];
const native = { HEAPU8: new Uint8Array(128 * 1024) };
let next = 8, malformedChain = false, failAfterImport = false, failPublic = false;
const view = () => new DataView(native.HEAPU8.buffer);
native._malloc = size => { const address = next; next = (next + size + 7) & ~7; return address; };
native._free = () => {};
native._freeBuffer = () => {};
for (const name of Object.keys(arity)) native[`_${name}`] = () => {};
function buffer(pointer, length, value) {
  const address = native._malloc(value.length);
  native.HEAPU8.set(value, address);
  view().setUint32(pointer, address, true); view().setUint32(length, value.length, true);
}
native.ccall = (name, resultType, types, args) => {
  calls.push({ name, args });
  if (name === 'digital_signature_key_free') { freed.push(args[0]); return; }
  if (name === 'getErrorMessage') return 'mock failure';
  assert.equal(args.length, arity[name], name);
  assert.equal(types.length, args.length);
  if (name === 'digital_signature_import_pkcs8') view().setUint32(args[4], 42, true);
  if (name === 'digital_signature_key_public') {
    if (failPublic) return -1;
    view().setInt32(args[1], 87, true); buffer(args[2], args[3], Uint8Array.of(1, 2, 3));
  }
  if (name === 'digital_signature_export_pkcs8') buffer(args[4], args[5], Uint8Array.of(0x30, 0));
  if (name === 'digital_signature_export_pkcs12') buffer(args[8], args[9], Uint8Array.of(0x30, 0));
  if (name === 'digital_signature_export_pkcs12_with_mac_iterations') buffer(args[9], args[10], Uint8Array.of(0x30, 0));
  if (name === 'digital_signature_import_pkcs12') {
    view().setUint32(args[4], 42, true);
    buffer(args[5], args[6], Uint8Array.of(0x30, 0));
    buffer(args[7], args[8], Uint8Array.of(0x30, malformedChain ? 0x80 : 0));
    if (failAfterImport) return -1;
  }
  if (name === 'signature_certificate_check_crl') view().setInt32(args[7], 1, true);
  if (name === 'signature_certificate_verify_chain_with_crls') {
    assert.equal(args[9], 17); // 16 intermediates require 17 CRLs.
    view().setInt32(args[11], 2, true);
  }
  return 0;
};
const api = createSignatureApi(native);
const bytes = Uint8Array.of(1);
const key = api.importPkcs8(bytes);
key.exportPkcs8();
assert.equal(calls.at(-1).args[3], 0);
key.exportPkcs8({ password: new Uint8Array() });
assert.equal(calls.at(-1).args[3], 1);
key.exportPkcs12(bytes, { password: bytes, certificates: [bytes] });
assert.equal(calls.at(-1).args[8], 600000);
key.exportPkcs12(bytes, { password: bytes, macIterations: 700000 });
assert.equal(calls.at(-1).args[8], 700000);
assert.throws(() => key.exportPkcs12(bytes, { password: bytes, macIterations: 0 }));
key.close();
const identity = api.importPkcs12(bytes, { password: bytes });
assert.deepEqual(identity.certificates, []);
identity.key.close();
assert.equal(api.checkCertificateCrl({ certificate: bytes, issuer: bytes, crl: bytes, at: 1 }), 1);
assert.equal(api.verifyCertificateChainWithCrls({ leaf: bytes, anchor: bytes,
  intermediates: Array(16).fill(bytes), crls: Array(17).fill(new Uint8Array()), at: 1 }), 2);
for (const failure of ['malformed', 'native', 'public']) {
  malformedChain = failure === 'malformed'; failAfterImport = failure === 'native'; failPublic = failure === 'public';
  const before = freed.length;
  assert.throws(() => api.importPkcs12(bytes, { password: bytes }));
  assert.equal(freed.length - before, 1, `Exactly one key release on ${failure} failure`);
}
console.log('PASS source-only JS PKI ABI, empty passwords, 17 CRLs and failure ownership');
