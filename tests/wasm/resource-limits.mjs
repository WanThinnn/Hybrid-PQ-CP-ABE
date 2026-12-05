// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { MAX_BUFFER_BYTES, MAX_CALL_BYTES, MAX_TEXT_BYTES, boundedSize, boundedText, budget, heapRange } from '../../bindings/wasm/runtime/limits.mjs';
import { createInvoker } from '../../bindings/wasm/runtime/buffers.mjs';
import { wrapModule } from '../../bindings/wasm/api/functional.mjs';
import { createSignatureApi } from '../../bindings/wasm/signatures/index.mjs';

for (const size of [-1, 1.5, NaN, Infinity, MAX_BUFFER_BYTES+1]) assert.throws(() => boundedSize(size), RangeError);
assert.equal(boundedSize(MAX_BUFFER_BYTES), MAX_BUFFER_BYTES);
const reserve = budget(); reserve(MAX_BUFFER_BYTES); reserve(MAX_BUFFER_BYTES);
assert.equal(MAX_CALL_BYTES, 2 * MAX_BUFFER_BYTES);
assert.throws(() => reserve(1), RangeError);
assert.throws(() => boundedText('x'.repeat(MAX_TEXT_BYTES+1)), RangeError);
assert.throws(() => boundedText('\u00e9'.repeat(MAX_TEXT_BYTES)), RangeError);
assert.equal(boundedText('policy'), 'policy');

const native = { HEAPU8: new Uint8Array(1024), _malloc: () => 16, _free() {}, _freeBuffer() {},
  ccall(name, _type, _types, args) {
    if (name === 'bad_output') {
      const view = new DataView(this.HEAPU8.buffer);
      view.setUint32(args[0], 256, true); view.setUint32(args[1], 0xffffffff, true);
    }
    return 0;
  } };
assert.throws(() => heapRange(native, 1020, 16), RangeError);
assert.throws(() => heapRange(native, 0, 1), RangeError);
native.HEAPU8[100] = 42;
assert.throws(() => createInvoker(native)('bad_output', [], 1), RangeError);
assert.equal(native.HEAPU8[100], 42, 'invalid length must not wipe unrelated heap bytes');

if (process.argv[2]) {
  const { default: createNative } = await import(pathToFileURL(process.argv[2]).href);
  const module = await createNative();
  const api = wrapModule(module);
  const keys = api.setup({ scheme: 0 });
  const secretKey = api.generateSecretKey({ masterSecretKey: keys.masterSecretKey, attributes: 'admin', scheme: 0 });
  const plaintext = Uint8Array.of(0, 1, 255);
  const ciphertext = api.encrypt({ publicKey: keys.publicKey, plaintext, policy: 'admin', scheme: 0 });
  assert.deepEqual(api.decrypt({ secretKey, ciphertext }), plaintext);
  assert.throws(() => api.encrypt({ publicKey: keys.publicKey, plaintext, policy: 'x'.repeat(MAX_TEXT_BYTES+1), scheme: 0 }), RangeError);
  const signatures = createSignatureApi(module);
  for (const algorithm of [0, 1, 2, 3, 44, 65, 87]) {
    const key = signatures.generateKey({ algorithm });
    try {
      assert.equal(signatures.verify({ message: plaintext, signature: key.sign(plaintext), publicKey: key.publicKey, algorithm }), true);
      assert.throws(() => key.csr('x'.repeat(MAX_TEXT_BYTES+1)), RangeError);
    } finally { key.close(); }
  }
  // Exercise the wrapper actually shipped next to the supplied binary as well.
  const { createPqCpAbe } = await import(pathToFileURL(process.argv[2]).href);
  const shipped = await createPqCpAbe();
  assert.throws(() => shipped.encrypt({ publicKey: keys.publicKey, plaintext, policy: 'x'.repeat(MAX_TEXT_BYTES+1), scheme: 0 }), RangeError);
  const shippedKey = shipped.signatures.generateKey({ algorithm: 1 });
  try {
    assert.throws(() => shippedKey.csr('x'.repeat(MAX_TEXT_BYTES+1)), RangeError);
  } finally { shippedKey.close(); }
  const { readFileSync } = await import('node:fs');
  const goBinary = new URL('./circl_ffi.wasm', pathToFileURL(process.argv[2]));
  const go = new globalThis.Go();
  const { instance } = await WebAssembly.instantiate(readFileSync(goBinary), go.importObject);
  assert.throws(() => instance.exports.mem.grow(32768), RangeError,
    'Go memory growth beyond the 2 GiB cap must be rejected by the engine');
}
console.log('PASS WASM resource policy: input/call/text limits, heap ranges, cleanup and available runtime');
