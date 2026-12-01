// SPDX-License-Identifier: Apache-2.0
/** Split only the bounded DER SEQUENCE OF Certificate produced by the native API. */
export function splitCertificates(encoded) {
  function node(offset, end) {
    if (offset + 2 > end || encoded[offset] !== 0x30) throw new Error('Invalid native certificate sequence');
    const start = offset;
    let length = encoded[offset + 1]; offset += 2;
    if (length & 0x80) {
      const count = length & 0x7f;
      if (count < 1 || count > 4 || offset + count > end || encoded[offset] === 0) throw new Error('Invalid DER length');
      length = 0;
      for (let i = 0; i < count; ++i) length = length * 256 + encoded[offset++];
      if (length < 128) throw new Error('Noncanonical DER length');
    }
    if (offset + length > end) throw new Error('Truncated DER certificate');
    return { start, offset, end: offset + length };
  }
  const root = node(0, encoded.length);
  if (root.end !== encoded.length) throw new Error('Trailing DER certificate bytes');
  const result = [];
  let offset = root.offset;
  while (offset < root.end) {
    const item = node(offset, root.end); offset = item.end;
    result.push(encoded.slice(item.start, item.end));
    if (result.length > 16) throw new Error('Too many certificates');
  }
  return result;
}

export function encodeCertificates(certificates) {
  const length = certificates.reduce((sum, cert) => sum + cert.length, 0);
  const octets = [];
  if (length < 128) octets.push(length);
  else {
    let n = length;
    while (n) { octets.unshift(n % 256); n = Math.floor(n / 256); }
    octets.unshift(0x80 | octets.length);
  }
  const output = new Uint8Array(1 + octets.length + length);
  output[0] = 0x30; output.set(octets, 1);
  let offset = 1 + octets.length;
  for (const cert of certificates) { output.set(cert, offset); offset += cert.length; }
  return output;
}
