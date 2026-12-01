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
import { SignatureKey, SignatureAlgorithm } from '/lib/wasm/loader.mjs';

const key = await SignatureKey.create({ algorithm: SignatureAlgorithm.ML_DSA_87 });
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
    key.verifyDocument({ document: signed, expectedCertificate: certificate });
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

For ABE, create a `PqCpAbe` object. Use `abe.encryptAndSignDocument` with a
`signer` and `abe.decryptAndVerifyDocument` for the combined workflow. Initialize
the signer with `new SignatureKey(abe.native, ...)` to share that runtime.
The [JavaScript / TypeScript reference](../../bindings/wasm/api.md) also documents
the retained functional API separately.
