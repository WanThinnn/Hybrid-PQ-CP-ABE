# CIRCL FFI bridge

Project-owned Go/C bridge for the vendored Cloudflare CIRCL implementation.

Starting with v6.2, this module is the canonical CIRCL bridge and builds
`libcircl_ffi` with the public internal header `circl_ffi.h`. It currently
provides TKN20 CP-ABE and the Ed448 primitive required by Composite signatures.

The TKN20 C symbols remain unchanged (`TKN20_*`). Ed448 uses
`CIRCL_Ed448_PublicKey`, `CIRCL_Ed448_Sign`, and
`CIRCL_Ed448_Verify`.

## v6.1 source compatibility

Starting with v6.2, `libcircl_ffi` is the only CIRCL binary/runtime. The old
`libcpabe_tkn20` binary aliases and legacy `lib/deps/tkn20/` paths are no
longer built or packaged. `cpabe_tkn20.h` remains under `include/circl/`
only as a source-compatibility shim that includes `circl_ffi.h`; consumers
must link or load `libcircl_ffi`. The `TKN20_*` ABI itself is unchanged.

The upstream CIRCL source remains in `vendor/circl/`; the local `go.mod`
uses a replace directive so builds remain offline and pinned to the vendored
source.
