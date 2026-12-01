# AC17 (FAME) FFI

SDK-owned Rust/C bridge to the MIT-licensed RABE backend in `vendor/rabe`.
This crate exposes **AC17 (FAME) CP-ABE only**. The backend is a Cargo path dependency
with `default-features = false`, enabling only `serde` and `ac17-cp`.
Other ABE schemes and AC17 (FAME) KP operations are not compiled for this bridge.

The fork is managed through `scripts/vendor.py`. The imported revision is
recorded in `vendor/upstreams.json` and `vendor/rabe/UPSTREAM.md`. Use the vendor
workflow to snapshot and publish backend changes, then import the published
revision and commit the vendored source in the SDK. The SDK's ordinary tracked
vendor files retain the source and any local integration metadata.

The bridge implementation is project code under the root Apache-2.0 license.
The RABE algorithm implementation retains its authorship and MIT license in
`vendor/rabe/LICENSE`. This module has its own buffer ABI and does not export
the retired third-party wrapper's object-pointer API.

## Contract

`include/rabe_ffi.h` declares setup, keygen, encrypt, decrypt, buffer free and
thread-local error retrieval. Keys and ciphertexts retain the RABE serde JSON
representation for compatibility; binary plaintext uses explicit pointer/length
pairs. Output buffers must be distinct, initially empty, and freed through this
bridge. No Rust key-object pointer crosses the ABI. Lengths are `size_t`.

The C++ adapter preserves the public SDK API and its existing policy/attribute
normalization. The internal bridge accepts UTF-8 whitespace-separated
attributes and RABE HumanPolicy syntax with quoted leaves.

Native and Emscripten builds use unwind panics, caught before the C ABI boundary.
The WASM SDK and Crypto++ use native WASM exceptions (-fwasm-exceptions);
consumers linking the Rust archives must use a compatible exception runtime.
Abort/OOM, invalid caller pointers and stack overflow remain outside recovery.

Encryption borrows plaintext through the bridge and backend. AES-GCM writes
nonce/ciphertext/tag into one output allocation; decryption borrows the input
ciphertext slice. Wire formats remain unchanged. A per-thread LRU holds up to
four validated public keys (exact JSON-byte match, at most 64 KiB per entry).
Master/user keys are never cached. Repeated encryption avoids key JSON parsing;
policy parsing/validation and output JSON serialization still occur.

Returned buffers and partial JSON serialization buffers are cleared. Backend
master/user key storage and random-scalar vectors are cleared on drop, KDF
buffers use Zeroizing, and AES key-schedule zeroization is enabled. This does
not guarantee erasure of register/stack copies, hash state or all pairing
arithmetic temporaries.
## Resource budgets

The bridge enforces defensive input limits before JSON parsing, policy parsing,
or pairing operations. These limits are resource-safety bounds, not expected
object sizes or cryptographic constraints.

| Input | Maximum accepted size |
| --- | --- |
| Public key JSON | 64 KiB |
| Master/user key JSON | 1 MiB |
| Ciphertext JSON | 8 MiB |
| Plaintext | 1 MiB |
| Policy text | 16 KiB |
| Attributes / policy leaves | 128 |
| Attribute length | 256 UTF-8 bytes |
| Policy syntax nesting / parsed tree depth | 32 |

Inputs exceeding these limits return `HCPABE_RABE_LIMIT` (`-5`); the C++
adapter maps this to `HCPABE_ERR_INVALID_PARAM`.

The same structural limits are checked again after deserialization where
applicable. These budgets limit memory and parser/pairing work; they do not
establish that an arbitrary cryptographic object is valid.

The SDK AC17 (FAME) path normally encapsulates short key material. The 1 MiB plaintext
limit is a defensive ceiling, not an indication that AC17 (FAME) should be used for
bulk file encryption.
## Build and checks

```sh
cargo +stable test --locked --manifest-path bindings/ffi/rabe/Cargo.toml
cargo +stable check --locked --manifest-path bindings/ffi/rabe/Cargo.toml --features rabe/all-schemes
```

Native dependency builds stage `rabe/rabe_ffi.h`, the static archive and shared
library using the existing `rabe` dependency slot. The generic artifact name
`rabe_ffi` is retained; the C symbols are `hcpabe_rabe_*`.

The fixture `tests/fixtures/ac17-legacy.json` contains generated test keys and
ciphertext, never production keys. It checks legacy decryption, issuing a fresh
user key from an old authority, and fresh encryption using an old public key.
