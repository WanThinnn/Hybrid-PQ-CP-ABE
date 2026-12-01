// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const loader=process.argv[2] ? pathToFileURL(process.argv[2]).href : '../../lib/wasm/loader.mjs';
const { createPqCpAbe }=await import(loader);
const sdk=await createPqCpAbe(), api=sdk.signatures;
const pdf=new Uint8Array(readFileSync(new URL('../../vendor/pqc-underskrift/tests/fixtures/sample.pdf',import.meta.url)));
const now=Math.floor(Date.now()/1000);
let count=0;
for(const algorithm of [0,1,2,3,44,65,87]) {
  const key=api.generateKey({algorithm}), other=api.generateKey({algorithm});
  try {
    const options={subject:'CN=Negative test',notBefore:now-60,notAfter:now+3600};
    const certificate=key.issueCertificate(options), wrong=other.issueCertificate(options);
    const signed=key.signPdf(pdf,certificate);
    const text=Buffer.from(signed).toString('latin1');
    const contents=/\/Contents\s*<([0-9A-Fa-f]+)>/.exec(text);
    assert.ok(contents);
    const start=contents.index+contents[0].indexOf('<')+1;
    const raw=Buffer.from(contents[1],'hex');
    function mutate(offset,value) {
      const copy=Buffer.from(raw);copy[offset]=value ?? (copy[offset]^1);
      const result=Buffer.from(signed);result.write(copy.toString('hex'),start,'ascii');return result;
    }
    const cases=[mutate(0,0x31),mutate(2),signed.slice(0,-32)];
    // Corrupt authenticated messageDigest and contentType OIDs inside CMS.
    for(const oid of ['06092a864886f70d010904','06092a864886f70d010903']) {
      const marker=Buffer.from(oid,'hex'), pos=raw.indexOf(marker);assert.ok(pos>=0);
      cases.push(mutate(pos+marker.length-1));
    }
    const br=/\/ByteRange\s*\[([^\]]+)\]/.exec(text);assert.ok(br);
    const numbers=br[1].trim().split(/\s+/).map(Number);
    for(const values of [[1,...numbers.slice(1)],[0,numbers[2]+1,...numbers.slice(2)],
                         [...numbers.slice(0,3),signed.length+1]]) {
      const replacement=values.join(' ');assert.ok(replacement.length<=br[1].length);
      const copy=Buffer.from(signed);copy.write(replacement.padEnd(br[1].length),br.index+br[0].indexOf('[')+1,'ascii');cases.push(copy);
    }
    for(const changed of cases) {
      assert.throws(()=>api.verifyPdf({pdf:changed,expectedCertificate:certificate}));++count;
    }
    assert.throws(()=>api.verifyPdf({pdf:signed,expectedCertificate:wrong}));
    assert.throws(()=>other.signPdf(pdf,certificate));
    // Exact authenticated metadata, signer and ciphertext bytes are mandatory.
    const metadata=Uint8Array.of(1,2,3), ct=Uint8Array.of(4,5,6);
    const envelope=key.signCiphertext(ct,{metadata});
    assert.deepEqual(api.verifyCiphertext({envelope,serverPublicKey:key.publicKey,algorithm,expectedMetadata:metadata}),ct);
    for(const changed of [envelope.slice(0,-1),Uint8Array.from(envelope,(v,i)=>i===25?v^1:v)])
      assert.throws(()=>api.verifyCiphertext({envelope:changed,serverPublicKey:key.publicKey,algorithm,expectedMetadata:metadata}));
  } finally {key.close();other.close();}
}
console.log(`PASS WASM/npm negative PDF/CMS: ${count} mutations, seven key/certificate mismatches and signed-envelope rejection`);
