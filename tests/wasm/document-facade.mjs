// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
const sdk=await import(process.argv[2]?pathToFileURL(process.argv[2]).href:'../../lib/wasm/loader.mjs');
const {PqCpAbe,SignatureKey,UserProfile,Scheme,KemMode}=sdk;
const first=await PqCpAbe.create({scheme:Scheme.AC17});
const native=first.native,config={dimensions:[{name:'role',attributes:['admin','denied']}]};
const authority=first.setupWithSigning();
const userA=first.keygenWithSigning({masterSecretKey:authority.masterSecretKey,attributes:'admin',algorithm:44});
const userB=first.keygenWithSigning({masterSecretKey:authority.masterSecretKey,attributes:'denied',algorithm:44});
try {
  assert.notDeepEqual(userA.publicKey,userB.publicKey);
  const sameAttributes=first.keygenWithSigning({masterSecretKey:authority.masterSecretKey,attributes:'admin',algorithm:44});
  try {assert.notDeepEqual(userA.publicKey,sameAttributes.publicKey);} finally {sameAttributes.close();}
  const message=Uint8Array.of(1,2,3),signature=userA.signer.sign(message);
  assert.equal(userA.signer.verify({message,signature,publicKey:userA.publicKey,algorithm:44}),true);
  assert.equal(userA.signer.verify({message,signature,publicKey:userB.publicKey,algorithm:44}),false);
  const ciphertext=first.encrypt({publicKey:authority.publicKey,plaintext:message,policy:'admin'});
  assert.deepEqual(first.decrypt({secretKey:userA.secretKey,ciphertext}),message);
  assert.throws(()=>first.decrypt({secretKey:userB.secretKey,ciphertext}));
} finally {userA.close();userB.close();}
assert.throws(()=>userA.signer.sign(Uint8Array.of(1)));
const pdf=new Uint8Array(readFileSync(new URL('../../vendor/pqc-underskrift/tests/fixtures/sample.pdf',import.meta.url)));
const signer=new SignatureKey(native,{algorithm:1}),now=Math.floor(Date.now()/1000);
const certificate=signer.issueCertificate({subject:'CN=User',notBefore:now-60,notAfter:now+3600});
try {
  for(const abe of [first,new PqCpAbe(native,{scheme:1}),...Object.values(KemMode).map(mode=>new PqCpAbe(native,{config,mode}))]) {
    const keys=abe.setupWithSigning({mlDsaParameterSet:87}),policy=abe.scheme===2?'role::admin':'admin';
    const secretKey=abe.keygen({masterSecretKey:keys.masterSecretKey,attributes:policy});
    const ciphertext=abe.encryptAndSignDocument({publicKey:keys.publicKey,document:pdf,policy,signer,certificate,aesKeyBits:128});
    assert.deepEqual(ciphertext.slice(0,3),Uint8Array.of(3,abe.scheme,16));
    const signed=abe.decryptAndVerifyDocument({secretKey,ciphertext,expectedCertificate:certificate});
    assert.equal(signer.verifyDocument({document:signed,expectedCertificate:certificate}),1);
    assert.throws(()=>abe.encryptAndSignDocument({publicKey:keys.publicKey,document:pdf,policy,signer:{},certificate}),TypeError);
    const decode=value=>new Uint8Array(Buffer.from(new TextDecoder().decode(value),'base64'));
    const agency=await SignatureKey.fromMlDsa({publicKey:decode(keys.verificationKey),
      secretKey:decode(keys.signingKey),parameterSet:87},{native});
    try {
      const serverCertificate=agency.issueCertificate({subject:'CN=Agency',notBefore:now-60,notAfter:now+3600});
      const updated=abe.countersignDocument({publicKey:keys.publicKey,secretKey,ciphertext,policy,signer:agency,
        userCertificate:certificate,serverCertificate});
      const final=abe.decryptAndVerifyDocument({secretKey,ciphertext:updated,expectedCertificate:serverCertificate,index:1});
      signer.verifyDocument({document:final,expectedCertificate:certificate,requireCurrentRevision:false});
      const old=abe.encryptAndSign({...keys,plaintext:pdf,policy,aesKeyBits:256});
      const migrated=abe.updateLegacyCiphertext({secretKey,ciphertext:old,oldVerificationKey:keys.verificationKey,signer,certificate});
      signer.verifyDocument({document:migrated,expectedCertificate:certificate});
    } finally {agency.close();}
  }
  const imported=await SignatureKey.fromEncoded(signer.exportKey(),{native});
  assert.deepEqual(imported.publicKey,signer.publicKey);imported.close();
  const verifier=new SignatureKey(native,{verificationOnly:true});
  verifier.verifyDocument({document:signer.signDocument(pdf,certificate),expectedCertificate:certificate});
  assert.throws(()=>verifier.sign(pdf));verifier.close();assert.throws(()=>verifier.verifyDocument({}));
  const keys=first.setup(),secret=first.keygen({...keys,attributes:'admin'});
  native.FS.writeFile('/class.pk',Buffer.from(keys.publicKey).toString('base64'));
  native.FS.writeFile('/class.sk',Buffer.from(secret).toString('base64'));
  native.FS.writeFile('/class.cert',certificate);native.FS.writeFile('/class.pdf',pdf);
  first.encryptAndSignDocumentFile({signer,publicKeyFile:'/class.pk',certificateFile:'/class.cert',
    documentFile:'/class.pdf',policy:'admin',outputFile:'/class.ct'});
  first.decryptAndVerifyDocumentFile({privateKeyFile:'/class.sk',certificateFile:'/class.cert',
    ciphertextFile:'/class.ct',outputFile:'/class.out'});
  signer.verifyDocument({document:native.FS.readFile('/class.out'),expectedCertificate:certificate});
  assert.throws(()=>first.decryptAndVerifyDocumentFile({privateKeyFile:'/class.sk',certificateFile:'/class.cert',
    ciphertextFile:'/class.ct',outputFile:'/class.out'}));
  const profile=await UserProfile.create({native,directory:'/class-user',abeUserKey:secret,algorithm:44});
  for(const context of [new Uint8Array(),Uint8Array.of(1,2,3)]) {
    const message=Uint8Array.of(4,5,6);
    const signature=context.length ? profile.sign(message,{context}) : profile.sign(message);
    assert.equal(signer.verify({message,signature,context,publicKey:profile.publicKey,algorithm:profile.algorithm}),true);
  }
  const cert=profile.certificate({subject:'CN=Profile',notBefore:now-60,notAfter:now+3600});
  signer.verifyDocument({document:profile.signDocument(pdf,cert),expectedCertificate:cert});
  profile.close();const reloaded=await UserProfile.load('/class-user',{native});reloaded.close();
  const independent=await SignatureKey.create({algorithm:44});
  try {
    const cert2=independent.issueCertificate({subject:'CN=Independent',notBefore:now-60,notAfter:now+3600});
    const ct=first.encryptAndSignDocument({publicKey:keys.publicKey,document:pdf,policy:'admin',signer:independent,certificate:cert2});
    first.decryptAndVerifyDocument({secretKey:secret,ciphertext:ct,expectedCertificate:cert2});
    assert.throws(()=>first.encryptAndSignDocumentFile({signer:independent}),/share a runtime/);
  } finally {independent.close();}
} finally {signer.close();}
assert.throws(()=>first.encryptAndSignDocument({signer,publicKey:pdf,document:pdf,policy:'admin',certificate}));
console.log('PASS object document facades: all schemes/modes, signatures, countersign, migration, profiles, lifetime and runtime ownership');
