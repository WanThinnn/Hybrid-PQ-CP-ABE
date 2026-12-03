#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0

import { open, readFile, realpath, rename, stat, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { Buffer } from 'node:buffer';
import { runSelfTest } from './selftest.mjs';
let createSignatureApi, encodeCertificates;

const keyFormatUsages = new Map([
  ['signature_export_pkcs8', '<private-key> <output.der>'],
  ['signature_import_pkcs8', '<input.der> <private-key>'],
  ['signature_export_pkcs12', '<private-key> <certificate> <output.p12>'],
  ['signature_import_pkcs12', '<input.p12> <private-key> <certificate> <chain.der>'],
  ['certificate_check_crl', '<certificate> <issuer> <crl>'],
  ['certificate_verify_chain_crls', '<leaf> <anchor>'],
]);

const schemes = new Map([['ac17', 0], ['tkn20', 1], ['covercrypt', 2]]);
const modes = ['hybridized', 'post_quantum', 'classic'];
const signatureAlgorithms = new Map([
  ['mldsa44-ed25519', 0], ['mldsa65-ed25519', 1], ['mldsa87-ed448', 2], ['mldsa87-ecdsa-p384', 3],
  ['mldsa44', 44], ['mldsa65', 65], ['mldsa87', 87],
]);
const signatureCommands = new Set([
  ...keyFormatUsages.keys(),
  'signature_keygen', 'signature_csr', 'signature_cert', 'document_sign', 'document_verify',
  'document_encrypt', 'document_decrypt', 'ciphertext_sign', 'ciphertext_verify',
  'document_countersign', 'document_migrate',
]);
const aliases = new Map([['setup-pqc', 'setup'], ['encrypt-pqc', 'encrypt'], ['decrypt-pqc', 'decrypt']]);
const actions = new Map([['setup', '--with-signing-keys'], ['encrypt', '--sign'], ['decrypt', '--verify']]);
const fieldsByCommand = new Map([
  ['setup', ['--file']],
  ['genkey', ['--master-key', '--attributes', '--user-key']],
  ['encrypt', ['--public-key', '--signing-key', '--file', '--policy', '--ciphertext']],
  ['decrypt', ['--user-key', '--verification-key', '--ciphertext', '--output']],
]);
const fields = new Set([...fieldsByCommand.values()].flat());
const signatureFields = ['--signing-key', '--verification-key'];
const fileCommands = new Map([
  ['genkey', {
    usage: '<master-key> <attributes> <user-key>', inputs: [0], scheme: true,
    symbol: 'generateSecretKey_with_scheme',
  }],
  ['encrypt', {
    usage: '<public-key> <file> <policy> <output>', inputs: [0, 1], scheme: true,
    symbol: 'hybrid_cpabe_encrypt_with_scheme',
  }],
  ['decrypt', {
    usage: '<user-key> <ciphertext> <output>', inputs: [0, 1],
    symbol: 'hybrid_cpabe_decrypt',
  }],
  ['encrypt-pqc', {
    usage: '<public-key> <signing-key> <file> <policy> <output>', inputs: [0, 1, 2], scheme: true,
    symbol: 'hybrid_cpabe_encrypt_and_sign_with_scheme',
  }],
  ['decrypt-pqc', {
    usage: '<user-key> <verification-key> <ciphertext> <output>', inputs: [0, 1, 2],
    symbol: 'hybrid_cpabe_decrypt_and_verify',
  }],
]);
const usages = new Map([
  ...keyFormatUsages,
  ['setup', '<directory-or-prefix>'],
  ['setup_buffer', ''],
  ['genkey_buffer', '<master-key> <attributes>'],
  ['encrypt_buffer', '<public-key> [signing-key] <text> <policy> <ciphertext>'],
  ['decrypt_buffer', '<user-key> [verification-key] <ciphertext>'],
  ['add_dimension', '<master-key> <dimension-json> <new-prefix>'],
  ['add_attribute', '<master-key> <dimension> <attribute> <new-prefix> [after]'],
  ['version', ''],
  ['genkey', fileCommands.get('genkey').usage],
  ['encrypt', '<public-key> [signing-key] <file> <policy> <ciphertext>'],
  ['decrypt', '<user-key> [verification-key] <ciphertext> <output>'],
  ['signature_keygen', '<algorithm> <private-key> <public-key>'],
  ['signature_csr', '<private-key> <subject> <csr>'],
  ['signature_cert', '<private-key> <subject> <certificate>'],
  ['document_sign', '<private-key> <certificate> <input> <output>'],
  ['document_verify', '<certificate> <input>'],
  ['document_encrypt', '<public-key> <private-key> <certificate> <input> <policy> <ciphertext>'],
  ['document_decrypt', '<user-key> <certificate> <ciphertext> <output>'],
  ['ciphertext_sign', '<private-key> <ciphertext> <envelope>'],
  ['ciphertext_verify', '<algorithm> <public-key> <envelope> <ciphertext>'],
  ['document_countersign', '<private-key> <server-certificate> <user-certificate> <user-key> <ciphertext> <public-key> <policy> <output>'],
  ['document_migrate', '<private-key> <certificate> <user-key> <verification-key> <ciphertext> <output>'],
]);

function usage(command) {
  if (keyFormatUsages.has(command)) return `Usage: pq-cp-abe ${command} ${keyFormatUsages.get(command)}\n` +
    'Options: --password-file FILE (first UTF-8 line, excluding LF/CRLF; required for PKCS#12),\n' +
    "         --intermediate FILE (repeat), --crl FILE (repeat; '-' is missing), --at UNIX,\n" +
    '         --mac-iterations N (PFX export only; default 600000)';
  const options = fieldsByCommand.get(command);
  const positional = `pq-cp-abe ${command} ${usages.get(command)}`.trimEnd();
  const action = actions.get(command.replace(/_buffer$/, ''));
  if (!options) return `Usage: ${positional}${action ? ` [${action}]` : ''}`;
  const required = options.filter(field => !signatureFields.includes(field));
  const signature = options.find(field => signatureFields.includes(field));
  const signing = action ? ` [${action}${signature ? ` ${signature} FILE` : ''}` +
    `${command === 'decrypt' ? '' : ' [--ml-dsa SET]'}]` : '';
  const aes = command === 'encrypt' ? ' [--aes-bits BITS]' : '';
  return `Usage: pq-cp-abe --${command} ${required.map(field => `${field} VALUE`).join(' ')}${signing}${aes}\n` +
    `   or: ${positional}`;
}

function help(command) {
  if (command) {
    if (!usages.has(command)) throw new UsageError(`Unknown command: ${command}`);
    console.log(usage(command));
    return;
  }
  console.log(
    'Usage: pq-cp-abe <command> [options] [arguments]\n\n' +
    'Commands\n' +
    '  Keys              setup, genkey\n' +
    '  Files             encrypt, decrypt\n' +
    '  Buffers           setup_buffer, genkey_buffer, encrypt_buffer, decrypt_buffer\n' +
    '  CoverCrypt        add_dimension, add_attribute\n' +
    '  Signing Identity  signature_keygen, signature_csr, signature_cert\n' +
    '  Key Containers    signature_export_pkcs8, signature_import_pkcs8\n' +
    '                    signature_export_pkcs12, signature_import_pkcs12\n' +
    '  Offline CRLs      certificate_check_crl, certificate_verify_chain_crls\n' +
    '  Documents         document_sign, document_verify, document_encrypt, document_decrypt\n' +
    '                    document_countersign, document_migrate\n' +
    '  Ciphertext        ciphertext_sign, ciphertext_verify\n' +
    '  Agent kit         agent-kit export <project>\n' +
    '  Info              version, help'
  );

  console.log(
    '  --test                         Run the full WASM self-test\n' +
    '  --scheme <name>                covercrypt (default), ac17, or tkn20\n' +
    '  --config <file>                CoverCrypt attributes and dimensions for setup\n' +
    '  --mode <name>                  hybridized (default), post_quantum, or classic\n' +
    '  --with-signing-keys            Generate ML-DSA keys during setup\n' +
    '  --sign                        Sign before encryption\n' +
    '  --verify                      Require a valid signature on decryption\n' +
    '  --aes-bits <bits>               128, 192, or 256 (default)\n' +
    '  --ml-dsa <set>                  44, 65, or 87 (default)\n' +
    '  --help                         Use <command> --help for command arguments',
  );
}

class UsageError extends Error {}

function parseArguments(args) {
  const options = new Map();
  const named = new Map();
  const flags = new Set();
  const positional = [];
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === '--') {
      positional.push(...args.slice(index + 1));
      break;
    }
    if (positional.length === 0 && arg.startsWith('--') && fieldsByCommand.has(arg.slice(2))) {
      positional.push(arg.slice(2));
    } else if (arg === '--pqc' || arg === '--allow-old-revision' || [...actions.values()].includes(arg)) {
      flags.add(arg);
    } else if (['--scheme', '--config', '--mode', '--aes-bits', '--ml-dsa', '--format', '--index', '--at', '--metadata', '--valid-days', '--password-file', '--intermediate', '--crl', '--mac-iterations'].includes(arg) || fields.has(arg)) {
      const value = args[++index];
      const target = fields.has(arg) ? named : options;
      if (value === undefined || value.startsWith('--')) throw new UsageError(`${arg} requires a value`);
      if (arg === '--intermediate' || arg === '--crl') {
        const values = options.get(arg) ?? []; values.push(value); options.set(arg, values);
        continue;
      }
      if (arg === '--intermediate' || arg === '--crl') target.set(arg, [...(target.get(arg) ?? []), value]);
      else {
        if (target.has(arg)) throw new UsageError(`${arg} was specified more than once`);
        target.set(arg, value);
      }
    } else if (arg.startsWith('-')) {
      throw new UsageError(`Unknown option: ${arg}`);
    } else {
      positional.push(arg);
    }
  }
  const [invoked, ...operands] = positional;
  const command = aliases.get(invoked) ?? invoked;
  if (!usages.has(command)) throw new UsageError(`Unknown command: ${command ?? '(missing)'}`);
  const fail = message => { throw new UsageError(`${message}\n${usage(command)}`); };
  if (!keyFormatUsages.has(command) && ['--password-file', '--intermediate', '--crl', '--mac-iterations'].some(option => options.has(option)))
    fail('Container/CRL options require a container or CRL command');
  const base = command.replace(/_buffer$/, '');
  const action = actions.get(base);
  for (const flag of flags) {
    if (flag === '--allow-old-revision' && signatureCommands.has(command)) continue;
    if (flag !== '--pqc' && flag !== action) fail(`${flag} is not valid for ${command}`);
  }
  const modernSigning = flags.has(action);
  const signed = aliases.has(invoked) || flags.has('--pqc') || modernSigning;
  if (signed && !action) fail(`Signature options are not valid for ${command}`);
  const aesBits = options.get('--aes-bits');
  const mlDsa = options.get('--ml-dsa');
  if (aesBits !== undefined && ((!['encrypt'].includes(base) && !['document_encrypt', 'document_countersign'].includes(command)) || !['128', '192', '256'].includes(aesBits))) {
    fail('--aes-bits requires 128, 192 or 256 on encryption/countersigning');
  }
  if (mlDsa !== undefined && (!signed || !['setup', 'encrypt'].includes(base) || !['44', '65', '87'].includes(mlDsa))) {
    fail('--ml-dsa requires 44, 65 or 87 with --with-signing-keys on setup or --sign on encryption');
  }
  let expected = fieldsByCommand.get(command);
  if (named.size) {
    if (operands.length || !expected) fail('Use named arguments on their own with setup, genkey, encrypt, or decrypt');
    if (command === 'setup' && named.has('--output')) {
      if (named.has('--file')) fail('Specify only one of --file and --output');
      named.set('--file', named.get('--output'));
      named.delete('--output');
    }
    if (!signed) expected = expected.filter(field => !signatureFields.includes(field));
    for (const field of named.keys()) if (!expected.includes(field)) fail(`${field} is not valid for ${command}`);
    for (const field of expected) {
      if (!named.has(field)) fail(`${command} requires ${field}`);
      operands.push(named.get(field));
    }
  } else {
    const positionFields = usages.get(command).split(' ').filter(Boolean);
    const omitted = Number(!signed && positionFields.some(field => /\[(signing|verification)-key\]/.test(field)));
    const count = positionFields.length - omitted;
    if (operands.length !== count && !(command === 'add_attribute' && operands.length === count - 1)) {
      fail(`Incorrect number of arguments for ${command}`);
    }
  }
  const schemeName = options.get('--scheme') ?? 'covercrypt';
  if (!schemes.has(schemeName)) throw new UsageError(`Unknown scheme: ${schemeName}`);
  return { command, operands, options, flags, scheme: schemes.get(schemeName), signed, modernSigning,
    aesBits: aesBits === undefined ? undefined : Number(aesBits), mlDsa: mlDsa === undefined ? undefined : Number(mlDsa) };
}

function checked(abe, symbol, args) {
  const types = args.map(arg => typeof arg === 'number' ? 'number' : 'string');
  const code = abe.ccall(symbol, 'number', types, args);
  if (code !== 0) {
    const message = abe.ccall('getErrorMessage', 'string', ['number'], [code]);
    throw new Error(`${message} (${code})`);
  }
}

async function writeOutputs(outputs, commit) {
  const files = [];
  try {
    for (const [path, bytes] of outputs) {
      files.push({ path, bytes, handle: await open(path, 'wx', 0o600) });
    }
    if (commit) await commit();
    for (const { handle, bytes } of files) {
      await handle.writeFile(bytes);
      await handle.close();
    }
  } catch (error) {
    await Promise.allSettled(files.map(async ({ path, handle }) => {
      await handle.close();
      await unlink(path);
    }));
    throw error;
  }
  for (const { path } of files) console.log(`Wrote ${path}`);
}

async function initialize(createHybridCPABE, { command, scheme, options }) {
  const setup = command === 'setup' || command === 'setup_buffer';
  const growth = command === 'add_dimension' || command === 'add_attribute';
  if (scheme !== schemes.get('covercrypt') || !(setup || growth)) return createHybridCPABE();
  const config = options.get('--config') ?? process.env.HCPABE_COVERCRYPT_CONFIG;
  if (setup && !config) throw new UsageError('CoverCrypt setup requires --config <file> or HCPABE_COVERCRYPT_CONFIG');
  const mode = options.get('--mode') ?? process.env.HCPABE_COVERCRYPT_MODE ?? 'hybridized';
  if (!modes.includes(mode)) throw new UsageError(`Unknown CoverCrypt mode: ${mode}`);
  const dimensions = setup ? await readFile(config) : null;
  return createHybridCPABE({ preRun: [module => {
    const path = '/attributes-dimensions.json';
    if (dimensions) {
      module.FS.writeFile(path, dimensions);
      module.ENV.HCPABE_COVERCRYPT_CONFIG = path;
    }
    module.ENV.HCPABE_COVERCRYPT_MODE = mode;
  }] });
}

function keyPaths(output, directory) {
  return [
    [directory ? join(output, 'cpabe_pk.key') : output + '_pk.key', 'cpabe_pk.key'],
    [directory ? join(output, 'cpabe_msk.key') : output + '_msk.key', 'cpabe_msk.key'],
  ];
}

async function setupKeys(abe, output, { scheme, signed, modernSigning, mlDsa }) {
  const existing = await stat(output).catch(error => {
    if (error.code !== 'ENOENT') throw error;
    return null;
  });
  if (existing && !existing.isDirectory()) throw new Error(`Setup path is an existing file: ${output}`);
  const names = keyPaths(output, existing);
  if (signed) {
    const label = modernSigning ? 'ml-dsa' : 'pqc';
    for (const key of ['pk', 'sk']) {
      const name = `${label}_${key}.key`;
      names.push([existing ? join(output, name) : `${output}_${name}`, name]);
    }
  }
  abe.FS.mkdir('/authority');
  const native = ['/authority', scheme];
  if (modernSigning) checked(abe, 'hybrid_cpabe_setup_with_signing_keys', [...native, mlDsa ?? 87]);
  else if (signed && mlDsa !== undefined) checked(abe, 'hybrid_cpabe_setup_with_ml_dsa', [...native, mlDsa]);
  else checked(abe, signed ? 'hybrid_cpabe_setup_with_pqc_scheme' : 'setup_with_scheme', native);
  await writeOutputs(names.map(([path, name]) => [path, abe.FS.readFile(`/authority/${name}`)]));
}

async function issueCoverCryptKey(abe, [master, attributes, output]) {
  // File-based CoverCrypt keygen updates the authority's tracing records.
  const path = await realpath(master);
  const temporary = `${path}.pq-cp-abe.tmp`;
  const staged = await open(temporary, 'wx', 0o600);
  let committed = false;
  try {
    abe.FS.writeFile('/master', await readFile(path));
    checked(abe, 'generateSecretKey_with_scheme', ['/master', attributes, '/output', schemes.get('covercrypt')]);
    await staged.writeFile(abe.FS.readFile('/master'));
    await staged.close();
    await writeOutputs([[output, abe.FS.readFile('/output')]], async () => {
      await rename(temporary, path);
      committed = true;
    });
  } finally {
    await staged.close();
    if (!committed) await unlink(temporary);
  }
}

async function operateOnFiles(abe, command, operands, scheme, extraParameters = []) {
  const parameters = operands.slice(0, -1);
  for (const index of command.inputs) {
    const path = `/input-${index}`;
    abe.FS.writeFile(path, await readFile(operands[index]));
    parameters[index] = path;
  }
  parameters.push('/output');
  if (command.scheme) parameters.push(scheme);
  checked(abe, command.symbol, [...parameters, ...extraParameters]);
  await writeOutputs([[operands.at(-1), abe.FS.readFile('/output')]]);
}

async function growAuthority(abe, command, [master, first, second, prefix, after]) {
  abe.FS.writeFile('/master', await readFile(master));
  if (command === 'add_dimension') {
    checked(abe, 'hybrid_cpabe_covercrypt_add_dimension', ['/master', await readFile(first, 'utf8'), '/updated']);
  } else {
    checked(abe, 'hybrid_cpabe_covercrypt_add_attribute', ['/master', first, second, after ?? 0, '/updated']);
  }
  const output = command === 'add_dimension' ? second : prefix;
  const existing = await stat(output).catch(error => {
    if (error.code !== 'ENOENT') throw error;
    return null;
  });
  if (existing && !existing.isDirectory()) throw new Error(`Growth path is an existing file: ${output}`);
  await writeOutputs(keyPaths(output, existing).map(([path, name]) => [
    path, abe.FS.readFile(name === 'cpabe_pk.key' ? '/updated_pk.key' : '/updated_msk.key'),
  ]));
}

async function runBufferCommand(abe, { command, operands, scheme, signed, aesBits, mlDsa }) {
  const args = [...operands];
  const inputCount = { setup_buffer: 0, genkey_buffer: 1, encrypt_buffer: signed ? 2 : 1,
    decrypt_buffer: signed ? 3 : 2 }[command];
  for (let index = 0; index < inputCount; index++) {
    const path = `/input-${index}`;
    abe.FS.writeFile(path, await readFile(args[index]));
    args[index] = path;
  }
  if (command === 'encrypt_buffer') args[args.length - 1] = '/output';
  const schemeName = [...schemes.keys()][scheme];
  const flags = ['--scheme', schemeName];
  if (signed) flags.push('--pqc');
  if (aesBits !== undefined) flags.push('--aes-bits', String(aesBits));
  if (mlDsa !== undefined) flags.push('--ml-dsa', String(mlDsa));
  const status = abe.callMain([command, ...flags, ...args]);
  if (status) throw new Error(`${command} failed with status ${status}`);
  if (command === 'encrypt_buffer') await writeOutputs([[operands.at(-1), abe.FS.readFile('/output')]]);
}


function signatureAlgorithm(value) {
  if (/^-?\d+$/.test(value)) {
    const id = Number(value);
    if ([0, 1, 2, 3, 44, 65, 87].includes(id)) return id;
  }
  const id = signatureAlgorithms.get(value.toLowerCase());
  if (id === undefined) throw new UsageError('Unknown signature algorithm');
  return id;
}

function decodeBase64File(bytes) {
  const text = Buffer.from(bytes).toString('ascii').replace(/\s+/g, '');
  return new Uint8Array(Buffer.from(text, 'base64'));
}

async function writeNewFile(path, bytes) {
  const handle = await open(path, 'wx', 0o600);
  try { await handle.writeFile(bytes); }
  finally { await handle.close(); }
  console.log(`Wrote ${path}`);
}

async function readPasswordFile(path) {
  const handle = await open(path, 'r');
  const buffer = new Uint8Array(1026);
  try {
    let length = 0;
    while (length < buffer.length) {
      const { bytesRead } = await handle.read(buffer, length, buffer.length - length, null);
      if (!bytesRead) break;
      const end = length + bytesRead;
      const newline = buffer.subarray(length, end).indexOf(10);
      if (newline !== -1) {
        length += newline;
        if (length && buffer[length - 1] === 13) --length;
        if (length > 1024) throw new Error('Password exceeds 1024 bytes');
        return buffer.slice(0, length);
      }
      length = end;
    }
    if (length > 1024) throw new Error('Password exceeds 1024 bytes');
    return buffer.slice(0, length);
  } finally {
    buffer.fill(0);
    await handle.close();
  }
}

async function runKeyFormatCommand(api, { command, operands: args, options }) {
  const isCrl = command.startsWith('certificate_');
  const isP12 = command.endsWith('pkcs12');
  const macIterations = Number(options.get('--mac-iterations') ?? 600000);
  if (options.has('--mac-iterations') && (command !== 'signature_export_pkcs12' ||
      !Number.isInteger(macIterations) || macIterations < 1 || macIterations > 1000000))
    throw new UsageError('--mac-iterations requires PFX export and a value in 1..1000000');
  const intermediates = options.get('--intermediate') ?? [];
  const crlPaths = options.get('--crl') ?? [];
  const passwordFile = options.get('--password-file');
  if (isCrl && passwordFile !== undefined) throw new UsageError('--password-file is not valid for CRL commands');
  if (!isCrl && options.has('--at')) throw new UsageError('--at is only valid for verification');
  if (intermediates.length && !['signature_export_pkcs12', 'certificate_verify_chain_crls'].includes(command)) throw new UsageError('--intermediate is not valid for this command');
  if (crlPaths.length && command !== 'certificate_verify_chain_crls') throw new UsageError('--crl is not valid for this command');
  if (intermediates.length > 16 || crlPaths.length > 17) throw new UsageError('Too many certificate/CRL files');
  if (isP12 && passwordFile === undefined) throw new UsageError('PKCS#12 requires --password-file (empty file allowed)');
  async function read(path, maximum = 16 * 1024 * 1024) {
    const handle = await open(path, 'r');
    try {
      const info = await handle.stat();
      if (!info.isFile() || info.size > maximum) throw new Error(`Input exceeds size limit or is not a file: ${path}`);
      const bytes = new Uint8Array(info.size);
      let offset = 0;
      while (offset < bytes.length) {
        const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
        if (!bytesRead) throw new Error(`Truncated input: ${path}`);
        offset += bytesRead;
      }
      return bytes;
    } finally { await handle.close(); }
  }
  async function load(path) {
    const encoded = await read(path, 16384);
    try { return api.importKey(encoded); } finally { encoded.fill(0); }
  }
  const password = passwordFile === undefined ? undefined : await readPasswordFile(passwordFile);
  try {
    if (isCrl) {
      const at = options.has('--at') ? BigInt(options.get('--at')) : undefined;
      const leaf = await read(args[0]), issuer = await read(args[1]);
      const status = command === 'certificate_check_crl' ? api.checkCertificateCrl({ certificate: leaf, issuer, crl: await read(args[2]), at }) :
        api.verifyCertificateChainWithCrls({ leaf, anchor: issuer, at,
          intermediates: await Promise.all(intermediates.map(path => read(path))),
          crls: await Promise.all(crlPaths.map(path => path === '-' ? new Uint8Array() : read(path))) });
      console.log(`Revocation status: ${['UNKNOWN', 'GOOD', 'REVOKED'][status]}`);
      return status === 1 ? 0 : status === 2 ? 3 : 2;
    }
    if (command === 'signature_import_pkcs12') {
      const encoded = await read(args[0]); let identity, exported;
      try {
        identity = api.importPkcs12(encoded, { password });
        exported = identity.key.exportKey();
        await writeOutputs([[args[1], exported], [args[2], identity.certificate], [args[3], encodeCertificates(identity.certificates)]]);
      } finally { encoded.fill(0); exported?.fill(0); identity?.key.close(); }
    } else if (command === 'signature_import_pkcs8') {
      const encoded = await read(args[0]); let key, exported;
      try {
        key = api.importPkcs8(encoded, { password }); exported = key.exportKey();
        await writeOutputs([[args[1], exported]]);
      } finally { encoded.fill(0); exported?.fill(0); key?.close(); }
    } else {
      const key = await load(args[0]); let encoded;
      try {
        if (command === 'signature_export_pkcs8') {
          encoded = key.exportPkcs8({ password }); await writeOutputs([[args[1], encoded]]);
        } else {
          encoded = key.exportPkcs12(await read(args[1]), { password, macIterations,
            certificates: await Promise.all(intermediates.map(path => read(path))) });
          await writeOutputs([[args[2], encoded]]);
        }
      } finally { encoded?.fill(0); key.close(); }
    }
    return 0;
  } finally { password?.fill(0); }
}

async function runSignatureCommand(abe, parsed) {
  const { command, operands, options, flags, scheme, aesBits } = parsed;
  const api = createSignatureApi(abe);
  if (keyFormatUsages.has(command)) {
    process.exitCode = await runKeyFormatCommand(api, parsed);
    return;
  }
  const format = 1; // PDF is the first explicit document adapter.
  const index = Number(options.get('--index') ?? 0);
  if (!Number.isSafeInteger(index) || index < 0) throw new UsageError('--index must be nonnegative');
  const at = options.has('--at') ? Number(options.get('--at')) : undefined;
  if (at !== undefined && (!Number.isSafeInteger(at) || at < 0)) throw new UsageError('--at must be nonnegative Unix seconds');
  const requireCurrentRevision = !flags.has('--allow-old-revision');
  const metadata = new TextEncoder().encode(options.get('--metadata') ?? '');
  const validDays = Number(options.get('--valid-days') ?? 365);
  if (!Number.isSafeInteger(validDays) || validDays <= 0) throw new UsageError('--valid-days must be positive');

  if (command === 'signature_keygen') {
    const key = api.generateKey({ algorithm: signatureAlgorithm(operands[0]) });
    try {
      await writeNewFile(operands[1], key.exportKey());
      await writeNewFile(operands[2], key.publicKey);
    } finally { key.close(); }
    return;
  }

  if (command === 'document_verify') {
    const algorithm = api.verifyDocument({
      document: new Uint8Array(await readFile(operands[1])),
      expectedCertificate: new Uint8Array(await readFile(operands[0])),
      format, index, at, requireCurrentRevision,
    });
    console.log(`Signature valid: ${algorithm}`);
    return;
  }

  if (command === 'document_decrypt') {
    const document = api.decryptAndVerifyDocument({
      abeUserKey: decodeBase64File(await readFile(operands[0])),
      ciphertext: new Uint8Array(await readFile(operands[2])),
      expectedCertificate: new Uint8Array(await readFile(operands[1])),
      format, index, at, requireCurrentRevision,
    });
    await writeNewFile(operands[3], document);
    return;
  }

  if (command === 'ciphertext_verify') {
    const ciphertext = api.verifyCiphertext({
      envelope: new Uint8Array(await readFile(operands[2])),
      serverPublicKey: new Uint8Array(await readFile(operands[1])),
      algorithm: signatureAlgorithm(operands[0]),
      expectedMetadata: metadata,
    });
    await writeNewFile(operands[3], ciphertext);
    return;
  }

  const keyPath = command === 'document_encrypt' ? operands[1] : operands[0];
  const key = api.importKey(new Uint8Array(await readFile(keyPath)));
  try {
    if (command === 'signature_csr') {
      await writeNewFile(operands[2], key.csr(operands[1]));
    } else if (command === 'signature_cert') {
      const now = Math.floor(Date.now() / 1000);
      await writeNewFile(operands[2], key.issueCertificate({
        subject: operands[1], notBefore: now - 60, notAfter: now + validDays * 86400,
      }));
    } else if (command === 'document_sign') {
      await writeNewFile(operands[3], key.signDocument(
        new Uint8Array(await readFile(operands[2])),
        new Uint8Array(await readFile(operands[1])), { format },
      ));
    } else if (command === 'document_encrypt') {
      const ciphertext = key.encryptAndSignDocument({
        document: new Uint8Array(await readFile(operands[3])),
        certificate: new Uint8Array(await readFile(operands[2])),
        abePublicKey: decodeBase64File(await readFile(operands[0])),
        policy: operands[4], format, scheme, aesKeyBits: aesBits ?? 256,
      });
      await writeNewFile(operands[5], ciphertext);
    } else if (command === 'ciphertext_sign') {
      await writeNewFile(operands[2], key.signCiphertext(
        new Uint8Array(await readFile(operands[1])), { metadata },
      ));
    } else if (command === 'document_countersign') {
      const updated = key.countersignDocument({
        ciphertext: new Uint8Array(await readFile(operands[4])),
        userCertificate: new Uint8Array(await readFile(operands[2])),
        serverCertificate: new Uint8Array(await readFile(operands[1])),
        abeUserKey: decodeBase64File(await readFile(operands[3])),
        abePublicKey: decodeBase64File(await readFile(operands[5])),
        policy: operands[6], format, scheme, aesKeyBits: aesBits ?? 256, at,
      });
      await writeNewFile(operands[7], updated);
    } else if (command === 'document_migrate') {
      const updated = key.updateLegacyCiphertext({
        ciphertext: new Uint8Array(await readFile(operands[4])),
        abeUserKey: decodeBase64File(await readFile(operands[2])),
        oldVerificationKey: decodeBase64File(await readFile(operands[3])),
        newCertificate: new Uint8Array(await readFile(operands[1])), format,
      });
      await writeNewFile(operands[5], updated);
    } else {
      throw new UsageError(`Unsupported signature command: ${command}`);
    }
  } finally { key.close(); }
}

async function main(args) {
  if (args[0] === 'agent-kit') {
    const { agentKitMain } = await import('./agent-kit.mjs');
    await agentKitMain(args.slice(1));
    return;
  }
  if (!args.length || (args.length === 1 && ['-h', '--help', 'help'].includes(args[0]))) {
    help();
    return;
  }
  if (args.length === 2 && (args[0] === 'help' || ['-h', '--help'].includes(args[1]))) {
    const invoked = (args[0] === 'help' ? args[1] : args[0]).replace(/^--/, '');
    help(aliases.get(invoked) ?? invoked);
    return;
  }
  const selfTest = args.length === 1 && args[0] === '--test';
  const version = args.length === 1 && ['-v', '--version'].includes(args[0]);
  const parsed = selfTest ? null : parseArguments(version ? ['version'] : args);
  ({ createSignatureApi } = await import('../../lib/wasm/signatures/index.mjs'));
  ({ encodeCertificates } = await import('../../lib/wasm/signatures/formats.mjs'));
  const { default: createHybridCPABE } = await import('../../lib/wasm/loader.mjs');
  if (selfTest) {
    await runSelfTest(createHybridCPABE);
    return;
  }
  const { command, operands, scheme, signed, aesBits, mlDsa } = parsed;
  const abe = await initialize(createHybridCPABE, parsed);
  if (signatureCommands.has(command)) {
    await runSignatureCommand(abe, parsed);
  } else if (command === 'version') {
    console.log(abe.ccall('getVersion', 'string', [], []));
  } else if (command === 'setup') {
    await setupKeys(abe, operands[0], parsed);
  } else if (command === 'genkey' && scheme === schemes.get('covercrypt')) {
    await issueCoverCryptKey(abe, operands);
  } else if (command === 'add_dimension' || command === 'add_attribute') {
    if (scheme !== schemes.get('covercrypt')) throw new UsageError('Authority growth requires --scheme covercrypt');
    await growAuthority(abe, command, operands);
  } else if (command.endsWith('_buffer')) {
    await runBufferCommand(abe, parsed);
  } else {
    const operation = fileCommands.get(signed ? `${command}-pqc` : command);
    const parameters = [];
    if (command === 'encrypt' && (aesBits !== undefined || mlDsa !== undefined)) {
      parameters.push(aesBits ?? 256);
      if (signed) parameters.push(mlDsa ?? 87);
      const symbol = signed ? 'hybrid_cpabe_encrypt_and_sign_with_params' : 'hybrid_cpabe_encrypt_with_params';
      await operateOnFiles(abe, { ...operation, symbol }, operands, scheme, parameters);
    } else {
      await operateOnFiles(abe, operation, operands, scheme);
    }
  }
}

try {
  await main(process.argv.slice(2));
} catch (error) {
  console.error(`pq-cp-abe: ${error.message}`);
  process.exitCode = error instanceof UsageError ? 2 : 1;
}
