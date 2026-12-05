// SPDX-License-Identifier: Apache-2.0
// Real OpenSSL key/PFX exchange against the selected WASM runtime.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const probe = (...args) => spawnSync('openssl', args, { encoding: 'utf8', timeout: 15000 });
const version = probe('version');
const help = probe('pkcs12', '-help');
const algorithms = probe('list', '-signature-algorithms');
const capable = !version.error && version.status === 0 && help.status === 0
  && algorithms.status === 0 && `${help.stdout}${help.stderr}`.includes('-pbmac1_pbkdf2')
  && algorithms.stdout.toUpperCase().includes('ML-DSA-65');
if (!capable) {
  if (process.env.HCPABE_REQUIRE_OPENSSL_TESTS === '1') {
    throw new Error('OpenSSL ML-DSA/PBMAC1 interoperability is required');
  }
  console.log('SKIP WASM OpenSSL interoperability: ML-DSA/PBMAC1-capable OpenSSL unavailable');
  process.exit(0);
}

const loader = process.argv[2] ? pathToFileURL(process.argv[2]).href : '../../lib/wasm/loader.mjs';
const { createPqCpAbe } = await import(loader);
const sdk = await createPqCpAbe();
const key = sdk.signatures.generateKey({ algorithm: 65 });
const directory = mkdtempSync(join(tmpdir(), 'wasm-openssl-'));
const password = new TextEncoder().encode('interop');
const now = Math.floor(Date.now() / 1000);
function run(...args) {
  const result = spawnSync('openssl', args, { cwd: directory, timeout: 30000 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, `openssl ${args[0]} failed: ${result.stderr}`);
  return result.stdout;
}
try {
  writeFileSync(join(directory, 'password'), password);
  writeFileSync(join(directory, 'key.der'), key.exportPkcs8({ password }));
  const certificate = key.issueCertificate({ subject: 'CN=WASM Interop', notBefore: now - 60, notAfter: now + 3600 });
  writeFileSync(join(directory, 'cert.der'), certificate);
  run('pkey', '-inform', 'DER', '-in', 'key.der', '-passin', 'file:password', '-out', 'key.pem');
  run('x509', '-inform', 'DER', '-in', 'cert.der', '-out', 'cert.pem');
  writeFileSync(join(directory, 'sdk.p12'), key.exportPkcs12(certificate, { password }));
  // MAC verification is enabled; never use -nomacver.
  run('pkcs12', '-in', 'sdk.p12', '-passin', 'file:password', '-noout');
  for (const pbmac1 of [false, true]) {
    run('pkcs12', '-export', '-inkey', 'key.pem', '-in', 'cert.pem',
      '-passout', 'file:password', '-out', 'external.p12',
      ...(pbmac1 ? ['-pbmac1_pbkdf2', '-pbmac1_pbkdf2_md', 'SHA256'] : []));
    const identity = sdk.signatures.importPkcs12(readFileSync(join(directory, 'external.p12')), { password });
    try {
      assert.deepEqual(identity.key.publicKey, key.publicKey);
      assert.deepEqual(identity.certificate, certificate);
    } finally { identity.key.close(); }
  }
  run('genpkey', '-algorithm', 'ML-DSA-65', '-outform', 'DER', '-out', 'external.der');
  const imported = sdk.signatures.importPkcs8(readFileSync(join(directory, 'external.der')));
  try {
    const message = Uint8Array.of(1, 2, 3);
    assert.equal(sdk.signatures.verify({ message, signature: imported.sign(message), publicKey: imported.publicKey, algorithm: 65 }), true);
  } finally { imported.close(); }
  console.log(`PASS WASM OpenSSL interoperability: PKCS#8, SDK PBMAC1, external PBMAC1/legacy PFX (${version.stdout.trim()})`);
} finally {
  key.close();
  assert.equal(dirname(resolve(directory)), resolve(tmpdir()));
  assert.match(basename(directory), /^wasm-openssl-/);
  rmSync(directory, { recursive: true, force: true });
}
