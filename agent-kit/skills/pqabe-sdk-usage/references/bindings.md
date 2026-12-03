# Python and JavaScript consumers

Use an application-specific environment and the interpreter/package version selected by the user. Installation needs registry access; do not reinstall packages already available merely to run an example. The Python package uses native shared libraries through ctypes. The npm package runs WebAssembly, not native DLL/SO bindings.

## Python

With Python 3.10+ and a compatible platform wheel:

```sh
python -m pip install pq-cp-abe
python -c "import pq_cp_abe as abe; print(abe.__version__, abe.get_version())"
python -m pq_cp_abe --help
```

The distribution/console script is `pq-cp-abe`; the import/module is `pq_cp_abe`. If the console command is not on PATH, use the same interpreter's `python -m pq_cp_abe`. A wheel contains its native runtime; no compiler is needed to use it. Match Python/native CPU architecture. Windows needs the Visual C++ runtime and the matching CIRCL DLL shipped beside the core DLL. An explicit `HCPABE_NATIVE_LIBRARY` selects a shared library file and must not point to an older unrelated build.

Save as `app.py` and run `python app.py`:

```python
from pq_cp_abe import KemMode, PolicyMismatchError, PqCpAbe

abe = PqCpAbe(
    config={"dimensions": [{"name": "department", "attributes": ["finance", "it"]}]},
    mode=KemMode.HYBRIDIZED,
)
authority = abe.setup()
allowed = abe.keygen(authority.master_secret_key, "department::finance")
denied = abe.keygen(authority.master_secret_key, "department::it")
message = b"hello from the SDK"
ciphertext = abe.encrypt(authority.public_key, message, "department::finance")
assert abe.decrypt(allowed, ciphertext) == message
try:
    abe.decrypt(denied, ciphertext)
except PolicyMismatchError:
    pass
else:
    raise AssertionError("Policy denial was not enforced")
print("Round trip and policy denial passed")
```

This single-process example demonstrates roles; real applications keep authority master secrets away from senders, recipients and browsers. Buffer calls consume bytes. SDK key files can have an outer Base64 layer; do not double-encode or pass file text as a raw key without checking the format.

## Node.js

Use a runtime compatible with the installed package's WASM features. Its manifest declares Node.js 18+; native WASM exception support must also be available. In the application directory:

```sh
npm install @wanthinnn/pq-cp-abe
npx @wanthinnn/pq-cp-abe --help
```

Save as `app.mjs` and run `node app.mjs`:

```js
import assert from 'node:assert/strict';
import { KemMode, PolicyMismatchError, PqCpAbe } from '@wanthinnn/pq-cp-abe';

const abe = await PqCpAbe.create({
  config: { dimensions: [{ name: 'department', attributes: ['finance', 'it'] }] },
  mode: KemMode.HYBRIDIZED,
});
const authority = abe.setup();
const allowed = abe.keygen({ masterSecretKey: authority.masterSecretKey, attributes: 'department::finance' });
const denied = abe.keygen({ masterSecretKey: authority.masterSecretKey, attributes: 'department::it' });
const message = new TextEncoder().encode('hello from the SDK');
const ciphertext = abe.encrypt({ publicKey: authority.publicKey, plaintext: message, policy: 'department::finance' });
assert.deepEqual(abe.decrypt({ secretKey: allowed, ciphertext }), message);
assert.throws(() => abe.decrypt({ secretKey: denied, ciphertext }), PolicyMismatchError);
console.log('Round trip and policy denial passed');
```

Initialization is asynchronous; crypto operations afterwards are synchronous and can block an event loop. Use `Uint8Array` for bytes. For `.js` files select ES modules in the application's package configuration rather than silently changing an existing project's module system.

## Browsers and files

Serve browser examples over HTTP(S). Keep the loader's Emscripten JS/WASM assets, CIRCL Go WASM and matching `wasm_exec.js` together. Configure bundlers/server URLs and WASM MIME handling; inspect network failures before changing cryptographic code. A native DLL/SO cannot replace these WASM assets. Consider a Web Worker for expensive crypto.

Use buffer methods with bytes from `File.arrayBuffer()` and create a Blob/download for output. JavaScript file APIs address the WASM virtual filesystem; populate/read its exposed FS explicitly. The Node CLI bridges host paths, while native/Python file APIs use the host filesystem. Never interpret a virtual-FS path as an automatically accessible host path.

More API and document-signing guides: [SDK documentation](https://wanthinnn.github.io/pq-cp-abe/sdk/). Match those guides' feature version to the installed runtime.
