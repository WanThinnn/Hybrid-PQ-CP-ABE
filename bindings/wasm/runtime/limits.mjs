// SPDX-License-Identifier: Apache-2.0
// Bounds for high-level synchronous SDK calls; raw malloc/FS remain low-level APIs.
export const MAX_BUFFER_BYTES = 256 * 1024 * 1024;
export const MAX_CALL_BYTES = 512 * 1024 * 1024;
export const MAX_TEXT_BYTES = 1024 * 1024;
export function boundedSize(size) {
  if (!Number.isSafeInteger(size) || size < 0 || size > MAX_BUFFER_BYTES)
    throw new RangeError('WASM buffer exceeds the 256 MiB SDK limit');
  return size;
}
export function budget() {
  let used = 0;
  return size => {
    boundedSize(size);
    if (used + size > MAX_CALL_BYTES) throw new RangeError('WASM call exceeds the 512 MiB SDK budget');
    used += size;
  };
}
export function boundedText(value) {
  if (value.length > MAX_TEXT_BYTES || new TextEncoder().encode(value).length > MAX_TEXT_BYTES)
    throw new RangeError('WASM text exceeds the 1 MiB SDK limit');
  return value;
}
export function heapRange(native, pointer, size) {
  boundedSize(size);
  if (!Number.isSafeInteger(pointer) || pointer < 0 || (size && !pointer) || pointer > native.HEAPU8.length - size)
    throw new RangeError('Native WASM buffer is outside linear memory');
}
