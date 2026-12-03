// SPDX-License-Identifier: Apache-2.0
// Offline PKI acceptance against the real WASM runtime; no network is used.
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

const loader = process.argv[2]
  ? pathToFileURL(process.argv[2]).href
  : "../../lib/wasm/loader.mjs";
const { createPqCpAbe, RevocationStatus } = await import(loader);
const sdk = await createPqCpAbe();
const api = sdk.signatures;
const now = Math.floor(Date.now() / 1000);
const algorithms = [0, 1, 2, 3, 44, 65, 87];

function concat(...chunks) {
  const length = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.length;
  }
  return output;
}

function der(tag, body) {
  let length;
  if (body.length < 128) {
    length = Uint8Array.of(body.length);
  } else {
    const bytes = [];
    let value = body.length;
    while (value) {
      bytes.unshift(value & 0xff);
      value >>>= 8;
    }
    length = Uint8Array.of(0x80 | bytes.length, ...bytes);
  }
  return concat(Uint8Array.of(tag), length, body);
}

function parts(encoded) {
  let offset = 0;
  const result = [];
  while (offset < encoded.length) {
    const start = offset;
    const tag = encoded[offset++];
    let length = encoded[offset++];
    if (length & 0x80) {
      const count = length & 0x7f;
      length = 0;
      for (let i = 0; i < count; i++)
        length = (length << 8) | encoded[offset++];
    }
    const end = offset + length;
    if (end > encoded.length) throw new Error("Malformed DER");
    result.push({
      tag,
      body: encoded.slice(offset, end),
      encoded: encoded.slice(start, end),
    });
    offset = end;
  }
  return result;
}

function utc(seconds) {
  const date = new Date(seconds * 1000);
  const two = (value) => String(value).padStart(2, "0");
  const text =
    `${two(date.getUTCFullYear() % 100)}${two(date.getUTCMonth() + 1)}${two(date.getUTCDate())}` +
    `${two(date.getUTCHours())}${two(date.getUTCMinutes())}${two(date.getUTCSeconds())}Z`;
  return der(0x17, new TextEncoder().encode(text));
}

function makeCrl(
  key,
  issuer,
  leaf,
  at,
  {
    revoked = false,
    nextUpdate = true,
    extraExtension = new Uint8Array(),
  } = {},
) {
  const ca = parts(parts(issuer)[0].body)[0];
  const caFields = parts(ca.body);
  const leafFields = parts(parts(parts(leaf)[0].body)[0].body);
  const algorithm = caFields[2].encoded;
  const name = caFields[5].encoded;

  const fields = [
    der(0x02, Uint8Array.of(0x01)),
    algorithm,
    name,
    utc(at - 30),
  ];
  if (nextUpdate) fields.push(utc(at + 300));
  if (revoked) {
    fields.push(
      der(0x30, der(0x30, concat(leafFields[1].encoded, utc(at - 60)))),
    );
  }
  if (extraExtension.length) fields.push(der(0xa0, der(0x30, extraExtension)));

  const tbs = der(0x30, concat(...fields));
  return der(
    0x30,
    concat(tbs, algorithm, der(0x03, concat(Uint8Array.of(0), key.sign(tbs)))),
  );
}

for (const algorithm of algorithms) {
  const ca = api.generateKey({ algorithm });
  const user = api.generateKey();
  try {
    const root = ca.issueCertificate({
      subject: "CN=WASM Offline PKI CA",
      isCa: true,
      notBefore: now - 120,
      notAfter: now + 3600,
    });
    const leaf = ca.issueCertificate({
      subject: "CN=WASM Offline PKI User",
      subjectPublicKey: user.publicKey,
      subjectAlgorithm: user.algorithm,
      issuerCertificate: root,
      notBefore: now - 120,
      notAfter: now + 3600,
    });

    const good = makeCrl(ca, root, leaf, now);
    const revoked = makeCrl(ca, root, leaf, now, { revoked: true });
    const noNextUpdate = makeCrl(ca, root, leaf, now, { nextUpdate: false });

    assert.equal(
      api.checkCertificateCrl({
        certificate: leaf,
        issuer: root,
        crl: good,
        at: now,
      }),
      RevocationStatus.GOOD,
    );
    assert.equal(
      api.checkCertificateCrl({
        certificate: leaf,
        issuer: root,
        crl: revoked,
        at: now,
      }),
      RevocationStatus.REVOKED,
    );
    assert.equal(
      api.checkCertificateCrl({
        certificate: leaf,
        issuer: root,
        crl: good,
        at: now + 300,
      }),
      RevocationStatus.UNKNOWN,
    );
    assert.equal(
      api.checkCertificateCrl({
        certificate: leaf,
        issuer: root,
        crl: new Uint8Array(),
        at: now,
      }),
      RevocationStatus.UNKNOWN,
    );
    assert.equal(
      api.checkCertificateCrl({
        certificate: leaf,
        issuer: root,
        crl: noNextUpdate,
        at: now,
      }),
      RevocationStatus.UNKNOWN,
    );

    assert.equal(
      api.verifyCertificateChainWithCrls({
        leaf,
        anchor: root,
        crls: [good],
        at: now,
      }),
      RevocationStatus.GOOD,
    );
    assert.equal(
      api.verifyCertificateChainWithCrls({
        leaf,
        anchor: root,
        crls: [revoked],
        at: now,
      }),
      RevocationStatus.REVOKED,
    );
    assert.throws(() =>
      api.verifyCertificateChainWithCrls({
        leaf,
        anchor: root,
        crls: [],
        at: now,
      }),
    );

    const tampered = good.slice();
    tampered[tampered.length - 1] ^= 1;
    assert.throws(() =>
      api.checkCertificateCrl({
        certificate: leaf,
        issuer: root,
        crl: tampered,
        at: now,
      }),
    );

    const delta = der(
      0x30,
      concat(
        der(0x06, Uint8Array.of(0x55, 0x1d, 0x1b)),
        der(0x04, der(0x02, Uint8Array.of(0x01))),
      ),
    );
    const deltaCrl = makeCrl(ca, root, leaf, now, { extraExtension: delta });
    assert.throws(() =>
      api.checkCertificateCrl({
        certificate: leaf,
        issuer: root,
        crl: deltaCrl,
        at: now,
      }),
    );
  } finally {
    user.close();
    ca.close();
  }
}

console.log(
  "PASS WASM offline PKI: CRL signatures, freshness, revocation, chain validation, tampering and delta-CRL rejection across seven algorithms",
);
