// SPDX-License-Identifier: Apache-2.0
// Keep one persistent CIRCL Go runtime, shared by independent Emscripten instances.
let runtime;
async function readBinary(url) {
  if (url.protocol === 'file:') {
    const { readFile } = await import('node:fs/promises');
    return readFile(url);
  }
  const response = await fetch(url);
  if (!response.ok) throw new Error(`Cannot load ${url}: ${response.status}`);
  return new Uint8Array(await response.arrayBuffer());
}
async function startCIRCL() {
  if (!globalThis.crypto && typeof process !== 'undefined') {
    globalThis.crypto = (await import('node:crypto')).webcrypto;
  }
  await import('../wasm_exec.js');
  const go = new globalThis.Go();
  const { instance } = await WebAssembly.instantiate(
    await readBinary(new URL('../circl_ffi.wasm', import.meta.url)), go.importObject);
  // run() registers both the v6.2 callback and the v6.1 alias before Go parks.
  const running = go.run(instance);
  running.catch(error => console.error('CIRCL runtime terminated:', error));
  const circl = globalThis.__hybridCIRCL ?? globalThis.__hybridTKN20;
  if (typeof circl !== 'function') {
    throw new Error('CIRCL runtime did not initialize');
  }
  return circl;
}
export default async function createHybridCPABE(options = {}) {
  runtime ??= startCIRCL();
  const circl = await runtime;
  const imported = await import('../hybrid-pq-cp-abe.mjs');
  const factory = imported.default ?? globalThis.createHybridCPABE;
  const wasmBinary = await readBinary(new URL('../hybrid-pq-cp-abe.wasm', import.meta.url));
  return factory({ ...options, wasmBinary, circl, tkn20: circl, noInitialRun: true });
}
