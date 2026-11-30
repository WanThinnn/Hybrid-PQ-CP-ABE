# CIRCL FFI bridge

Project-owned Go/C bridge for the vendored Cloudflare CIRCL implementation.

Starting with v6.2, this module is the canonical CIRCL bridge and builds
`libcircl_ffi` with the public internal header `circl_ffi.h`. It currently
provides TKN20 CP-ABE and the Ed448 primitive required by Composite signatures.

The TKN20 C symbols remain unchanged (`TKN20_*`). Ed448 uses
`CIRCL_Ed448_PublicKey`, `CIRCL_Ed448_Sign`, and
`CIRCL_Ed448_Verify`.

## v6.1 compatibility

v6.2 packages also publish `libcpabe_tkn20` as a compatibility alias and
`cpabe_tkn20.h` as a compatibility header. Existing v6.1 consumers can keep
using the old library/header names without changing the TKN20 ABI. Native
packages also retain `lib/deps/tkn20/` and `include/tkn20/`; the legacy include
directory contains both `cpabe_tkn20.h` and `circl_ffi.h` so the shim remains
self-contained. New v6.2 builds and documentation use `libcircl_ffi` and
`circl_ffi.h`.

The upstream CIRCL source remains in `vendor/circl/`; the local `go.mod`
uses a replace directive so builds remain offline and pinned to the vendored
source.
