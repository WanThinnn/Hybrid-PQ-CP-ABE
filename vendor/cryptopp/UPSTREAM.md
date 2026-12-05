# Upstream

- Project: Crypto++
- Repository: https://github.com/weidai11/cryptopp
- Vendored commit: `5873a73a231c95771f5bbf3466a484952fb22780`
- Upstream author/maintainers: Wei Dai and Crypto++ contributors
- License: see `License.txt`

The upstream license and copyright notices are retained unchanged.

Local Apple arm64 CPU-dispatch backport: optional CRC32, SHA-3 and SHA-512
features are queried with `sysctlbyname` instead of testing the CPU brand
against `Apple M1`. Adapted from the cryptopp-modern fork's Apple ARM
feature-detection fix (cryptopp-modern 2026.9.1, upstream issue #1373).
The legacy Apple PowerPC `AppleMachineInfo` helper remains available only
under `__POWERPC__`, as in the fork, for compatibility with existing Altivec
detection. This patch does not replace Crypto++ 8.9.0 or change its license.

Local security backports from cryptopp-modern 2026.12.0 source:
- `src/pubkey/xed25519.cpp` and `include/cryptopp/xed25519.h`: Ed25519
  canonical public keys, Ed25519-specific small-order rejection, strict
  signature input handling, and reset of verification accumulator state.
- `src/pubkey/donna_32.cpp` and `src/pubkey/donna_64.cpp`: canonical public
  key and signature scalar checks in both Ed25519 verification backends.
- `src/core/asn.cpp`: bound `DERReencode` BER nesting to 32 levels
  (upstream issue #1353).
- `src/test/validat9.cpp`: Ed25519 negative test vectors.
- `src/core/tweetnacl.cpp`: reject non-canonical Ed25519 signature scalars
  (`S >= L`) in the NaCl verifier (upstream issue #1352).
- `src/hash/blake2.cpp`: validate BLAKE2s/BLAKE2b digest size, keyed input,
  salt and personalization at runtime (GHSA-796q-fcgc-jpr9).
- `include/cryptopp/elgamal.h`: reject oversized plaintext before encrypting
  (GHSA-9h6m-rc67-h3j9), and avoid writing plaintext to the caller on
  failed symmetric decryption (CVE-2024-28285 hardening component).
- `include/cryptopp/pubkey.h`: ensure DSA/ECDSA signatures have nonzero r/s,
  retrying probabilistic signatures or rejecting invalid deterministic output
  (upstream issue #1342).
- `src/pubkey/dsa.cpp`: reject malformed signature components, invalid P1363
  field sizes, and insufficient DER/OpenPGP output buffers before writing
  (cryptopp-modern PR #159).
- `src/modes/authenc.cpp`: reject empty AEAD tags (upstream issue #1364)
  and skip AuthenticateData calls on zero-length input.
- `src/test/validat9.cpp`: upstream regression coverage for signature format
  conversion; `src/test/validat4.cpp`: selected GCM zero-tag regression cases.
These patches retain the existing Crypto++ 8.9.0 API and source layout.

Local integration patch: `DoDllPowerUpSelfTest` supplies an expected module MAC
only when FIPS compliance mode is enabled. The ordinary MSVC DLL runs
the algorithm self-tests without requiring the legacy Win32 MAC-generation tool.
The compliance-enabled path retains its integrity check.

The ordinary `/MD` DLL also defines `CRYPTOPP_USE_CRT_ALLOCATORS` to use the
shared CRT's standard allocation functions instead of legacy MSVCRT allocator
discovery. The legacy DLL profile keeps its existing allocator hooks.
