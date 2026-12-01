# Internal FFI modules

This directory holds the project-owned **native foreign-function interfaces**
used by the Hybrid PQ-CP-ABE SDK's C/C++ core. These are **not**
language-facing SDKs or separately versioned Python/JavaScript packages.

| Module | Language | Interface to the native SDK | Cryptographic / document engine |
| --- | --- | --- | --- |
| `covercrypt/` | Rust | C ABI (`covercrypt_ffi.h`) | Vendored Cosmian CoverCrypt |
| `circl/` | Go | C ABI (`circl_ffi.h`; `cpabe_tkn20.h` compatibility shim) | Vendored Cloudflare CIRCL: TKN20 + Ed448 |
| `pqc-underskrift/` | Rust | C ABI (`pqc_underskrift_ffi.h`) | Vendored pqc-underskrift (PDF/CMS only) |
| `rabe/` | Rust | C ABI (`rabe_ffi.h`) | Vendored RABE, AC17 (FAME) CP-ABE only |

**Public-facing integrations** remain alongside this directory:
`bindings/python/` (ctypes SDK over the native library), `bindings/wasm/`
(browser/Node WebAssembly SDK), and `bindings/npm/` (npm packaging).

The common dependency source lives in `vendor/`. The Rust crates reference it
using `../../../vendor/...`; the Go module also resolves CIRCL through
`../../../vendor/circl`. Do not duplicate upstream code in this folder.

Build dependencies through `make deps`, or build the PDF C ABI bridge alone
with `make pdf-deps`. Optional WASM PDF staging is `make wasm-pdf-deps`.
The PDF/CMS transport delegates signing to `src/signatures/` and is integrated
into the public native/Python/WASM document workflows. The RABE module exports buffer operations only and compiles
with the backend's `serde` + `ac17-cp` features.

Moving one of these modules requires updating its Cargo/Go relative path
dependencies, CI Go module paths, scripts, vendor fingerprint inputs, release
packaging, and documentation. Starting with v6.2, the canonical CIRCL binary/runtime is `libcircl_ffi`
with `circl_ffi.h`. The old `libcpabe_tkn20` binary alias is no longer shipped; `cpabe_tkn20.h`
remains only as a source-compatibility shim that includes `circl_ffi.h`.
