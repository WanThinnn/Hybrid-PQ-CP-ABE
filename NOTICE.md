# Hybrid PQ-CP-ABE SDK

## Copyright 2026 Elio aka WanThinnn

Original project code for which the project has licensing authority is
licensed under the Apache License, Version 2.0. The license text is provided
in LICENSE. This Apache-2.0 grant does not relicense third-party code.

Third-party components retain their own copyright notices and license terms.

| Component | License / status |
| --- | --- |
| circl (Cloudflare) | BSD-3-Clause |
| liboqs (Open Quantum Safe) | MIT; some bundled submodules carry additional terms |
| Crypto++ | BSL-1.0 |
| rabe (Fraunhofer AISEC) | MIT |
| pqc-underskrift / underskrift | BSD-2-Clause |
| CoverCrypt (Cosmian) | BUSL-1.1 |
| SDK-owned AC17 (FAME) CP-ABE FFI | Apache-2.0; implemented under bindings/ffi/rabe |
| Go runtime and Go module dependencies | Their respective upstream licenses; collected during release packaging |
| Emscripten WASM runtime components | Emscripten MIT/NCSA; musl MIT; libc++/libc++abi Apache-2.0 WITH LLVM-exception |

## CoverCrypt production-use notice

The BUSL-1.1 text vendored at vendor/cover_crypt/LICENSE.md contains an
Additional Use Grant stating that production use may not exceed a total of
4 vCPUs on virtual machines or 2 physical cores on bare-metal machines. The
grant also states that this use does not include offering the Licensed Work
to third parties. The vendored license text is controlling; this notice is
only a summary and does not modify those terms.

Every release package is expected to contain THIRD_PARTY_LICENSES.txt with
the collected third-party license texts and dependency inventory. Release CI
fails when a required vendor or resolved dependency license file is missing.

## NO WARRANTY / SECURITY STATUS


The software is provided without warranties as stated in the applicable
licenses. This project has not been independently security-audited unless a
specific release explicitly states otherwise.
