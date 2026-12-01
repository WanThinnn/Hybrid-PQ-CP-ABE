---
title: Browser (WASM)
icon: lucide/globe
---

# Browser (WASM)

Serve the matching WASM distribution over HTTP(S), preserving its relative
module, WASM and Go runtime assets. This example uses the distribution's
`/lib/wasm/loader.mjs`. It does not require a bare npm import in the browser.

```html
<input id="pdf" type="file" accept="application/pdf">
<button id="sign" disabled>Sign PDF locally</button>
<a id="download" hidden>Download signed PDF</a>
<script type="module">
import { createPqCpAbe, SignatureAlgorithm } from '/lib/wasm/loader.mjs';

const sdk = await createPqCpAbe();
const key = sdk.signatures.generateKey({ algorithm: SignatureAlgorithm.ML_DSA_87 });
const now = Math.floor(Date.now()/1000);
const certificate = key.issueCertificate({ subject: 'CN=Local demo',
  notBefore: now-60, notAfter: now+3600 });
const input = document.querySelector('#pdf');
const button = document.querySelector('#sign');
const link = document.querySelector('#download');
let url;
button.disabled = false;
button.onclick = async () => {
  if (!input.files[0]) return;
  try {
    const pdf = new Uint8Array(await input.files[0].arrayBuffer());
    const signed = key.signDocument(pdf, certificate);
    sdk.signatures.verifyDocument({ document: signed, expectedCertificate: certificate });
    if (url) URL.revokeObjectURL(url);
    url = URL.createObjectURL(new Blob([signed], {type: 'application/pdf'}));
    link.href = url; link.download = 'signed.pdf'; link.hidden = false;
  } catch (error) { console.error('Signing failed', error); }
};
window.addEventListener('pagehide', () => {
  key.close(); if (url) URL.revokeObjectURL(url);
}, {once: true});
</script>
```

The demo generates a new identity on every load and pins its own certificate;
it does not establish a trusted real-world identity. Handle enrollment and
persistence explicitly in your application. A WASM profile is in the module's
virtual filesystem and does not automatically survive a reload. Browser local
state cannot enforce server-wide replay prevention.

For ABE, use `sdk.setup`, `generateSecretKey`, `encrypt`, `decrypt` or the
object wrappers. For signed ABE PDFs use `key.encryptAndSignDocument` and
`sdk.signatures.decryptAndVerifyDocument`. File methods operate in `sdk.native.FS`;
they do not accept arbitrary browser host paths. See the
[full JavaScript / TypeScript reference](../../bindings/wasm/api.md).
