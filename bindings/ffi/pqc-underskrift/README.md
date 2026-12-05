# pqc-underskrift FFI bridge

Rust-to-C bridge for the vendored PDF/CMS engine, built with
`external-composite`. It prepares/parses document, CMS, X.509 and CSR structures;
private keys never enter this bridge. C++ in `src/security/` performs actual
cryptographic signing and verification using the SDK's existing providers.

## Integration and algorithms

The bridge is linked into native SDK and Python/WASM/npm document workflows.
All seven SDK selectors are supported: pure ML-DSA-44/65/87 and the four hybrids
with Ed25519, Ed448 or ECDSA P-384. Use public SDK document APIs in applications;
this internal ABI has its own status and ownership contracts.

## Internal C ABI

See [pqc_underskrift_ffi.h](include/pqc_underskrift_ffi.h):

| Family | Operations and contract |
| --- | --- |
| PDF preparation | `pqpdf_prepare`: opaque state and signing input |
| PDF finalization | `pqpdf_finalize`: externally produced signature to CMS/PDF |
| PDF extraction | `pqpdf_extract`: signing input, signature, certificate and revision coverage after structural/digest checks |
| Certificates | `pqcert_prepare`, `pqcert_finalize`, `pqcert_inspect`, `pqcert_information_free` |
| CSR | `pqcsr_prepare`, `pqcsr_finalize`, `pqcsr_inspect` |
| Ownership/diagnostics | `pqpdf_prepared_free`, `pqpdf_buffer_free`, `pqpdf_verification_free`, `pqpdf_last_error` |

The historical field name `attrs_hash` means **signing input**: pure ML-DSA uses
DER SignedAttrs (RFC 9882); composites use the specified 64-byte prehash
(RFC 10082/10073). Do not substitute one for the other or sign a composite
prehash with generic ML-DSA signing.

Initialize byte outputs to NULL/0, keep outputs distinct and inputs alive during
calls. Free Rust-owned buffers with the matching bridge free function, never
C/C++ `free`/`delete`. Invalid signature input can leave prepare state available
for correction; once finalization begins it consumes/nulls state, including on
CMS overflow. Abandon unused state with `pqpdf_prepared_free`.

The ABI exposes opaque state plus C buffer/information structs from the header.
Successful extraction is not proof of a valid signature, trusted signer,
certificate chain, revocation or timestamp status. C++ performs the cryptographic
checks before releasing a verified document.

## Build and acceptance

```sh
cargo build --manifest-path bindings/ffi/pqc-underskrift/Cargo.toml --release --locked
cargo test --manifest-path bindings/ffi/pqc-underskrift/Cargo.toml --locked
make pdf-deps
make wasm-pdf-deps
```

Native staging provides static/shared libraries and the header under
`build/deps/<platform>/`. WASM staging provides a static archive linked into the
main module. Crate name is `pqc-underskrift-ffi`; artifact/header basename is
`pqc_underskrift_ffi`. Do not also link the superseded standalone Rust library.

FFI tests cover ownership, structural rejection and Contents overflow.
Native/Python/WASM tests exercise real signatures and combined ABE workflows.
See [PDF signing](../../../docs/post-quantum-digital-signature/README.md) and
[native acceptance](../../../docs/post-quantum-digital-signature/replay-protection.md#acceptance-checks).

## Scope

SDK orchestration supports approval signatures and incremental multiple
signatures. Unsupported certification/field-lock policies fail closed.
Certificate/CSR encoding and restricted inspection are implemented. General
PKIX path discovery, network revocation, external timestamp/LTV services and
universal PDF-reader compatibility are not promised. SDK verification,
certificate trust and reader support are separate checks.
