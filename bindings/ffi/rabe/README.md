# SDK AC17 CP-ABE FFI

SDK-owned Rust/C bridge to the MIT-licensed RABE backend in `vendor/rabe`.
This crate exposes **AC17 CP-ABE only**. The backend is a Cargo path dependency
with `default-features = false`, enabling only `serde` and `ac17-cp`.
Other ABE schemes and AC17 KP operations are not compiled for this bridge.

The fork remains managed through `scripts/vendor.py`; this migration does not
change its Git index entry or push upstream. The feature gates are local fork
changes, visible with `python scripts/vendor.py status rabe`. A reviewable copy
is retained in `backend-ac17-features.patch`. Record and publish those fork
changes through the maintainer's vendor workflow before expecting an unchanged
pinned upstream revision to support the new Cargo features.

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

Native builds use unwind panics, catch them before the C ABI boundary and return
status codes. The existing Emscripten dependency profile uses panic=abort, so
unexpected backend panics cannot be recovered there; shape validation rejects
known truncated vectors before backend operations. This is not a proof that
every malformed cryptographic object is safe on an abort-profile target.

Bridge-owned returned buffers are cleared when released. RABE's internal
pairing/key types do not provide a comprehensive zeroization guarantee.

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
