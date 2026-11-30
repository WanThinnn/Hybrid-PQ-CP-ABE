# TKN20 C bridge

Project-owned Go/C bridge for Cloudflare CIRCL TKN20.

The upstream CIRCL source is vendored separately in `vendor/circl/` and pinned to v1.6.4. The local `go.mod` uses a `replace` directive so builds use that vendored source instead of downloading CIRCL again.
# Ed448 primitive bridge

The existing CIRCL Go runtime also exports `CIRCL_Ed448_PublicKey`,
`CIRCL_Ed448_Sign` and `CIRCL_Ed448_Verify` for the native Composite signature
module. These are independent of ABE and reuse the already vendored CIRCL
Ed448 implementation. They use pure Ed448 with an empty Ed448 context.

This internal fixed-size ABI expects a 57-byte seed/public key and a 114-byte
signature; messages are bounded to 1024 bytes (Composite representatives).
The caller owns every input/output buffer. The bridge catches panics and clears
its expanded private-key buffers after use. The JS/WASM callback implements
the same operations in the existing Go runtime; no second runtime is added.
