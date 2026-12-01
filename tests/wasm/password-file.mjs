// SPDX-License-Identifier: Apache-2.0
// Execute the actual CLI reader without requiring a built WASM runtime.
import assert from 'node:assert/strict';
import { open, mkdtemp, writeFile, unlink, rmdir, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';

const source = await readFile(new URL('../../bindings/wasm/cli.mjs', import.meta.url), 'utf8');
const start = source.indexOf('async function readPasswordFile(path) {');
assert.notEqual(start, -1);
const end = source.indexOf('\nasync function runKeyFormatCommand', start);
assert.notEqual(end, -1);
const readPasswordFile = runInNewContext(`${source.slice(start, end)}\nreadPasswordFile`, { open, Uint8Array, Error });
const directory = await mkdtemp(join(tmpdir(), 'pki-password-'));
const path = join(directory, 'password.txt');
const cases = [
  ['', ''], ['\nignored', ''], ['\r\nignored', ''],
  ['secret', 'secret'], ['secret\n', 'secret'], ['secret\r\n', 'secret'],
  ['secret\nignored', 'secret'], ['secret\r\n' + 'x'.repeat(10000), 'secret'],
  ['  secret \t\r\nignored', '  secret \t'], ['secret\r', 'secret\r'], ['sec\rret\n', 'sec\rret'],
  ['a'.repeat(1024), 'a'.repeat(1024)], ['a'.repeat(1024) + '\nignored', 'a'.repeat(1024)],
  ['a'.repeat(1024) + '\r\nignored', 'a'.repeat(1024)],
];
try {
  for (const [content, expected] of cases) {
    await writeFile(path, content);
    assert.equal(new TextDecoder().decode(await readPasswordFile(path)), expected);
  }
  for (const ending of ['', '\n', '\r\n']) {
    await writeFile(path, 'a'.repeat(1025) + ending);
    await assert.rejects(readPasswordFile(path), /1024/);
  }
  // Simulate short OS reads, including a CR/LF boundary between reads.
  const chunks = [Uint8Array.of(97, 98, 99, 13), Uint8Array.of(10, 120)];
  let closed = false;
  const shortReader = runInNewContext(`${source.slice(start, end)}\nreadPasswordFile`, {
    Uint8Array, Error,
    open: async () => ({
      async read(buffer, offset) {
        const chunk = chunks.shift() ?? new Uint8Array(); buffer.set(chunk, offset);
        return { bytesRead: chunk.length };
      },
      async close() { closed = true; },
    }),
  });
  assert.equal(new TextDecoder().decode(await shortReader('unused')), 'abc');
  assert.equal(closed, true);
} finally {
  await unlink(path).catch(error => { if (error.code !== 'ENOENT') throw error; });
  await rmdir(directory);
}
console.log('PASS JS password file: first line, LF/CRLF, whitespace, bounds and short reads');
