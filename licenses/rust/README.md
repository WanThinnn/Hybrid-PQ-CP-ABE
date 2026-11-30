# Rust license text sources

Both release collectors require nonempty license text for every Cargo package.
SPDX metadata, NOTICE alone, empty files and build caches do not satisfy this
check. An explicit Cargo `license_file` must exist and contain text.

Only the three SDK-owned FFI manifests/names in `scripts/license_metadata.py`
may fall back to the repository's Apache-2.0 LICENSE. Foreign crates never use
that fallback, including a crate that merely shares a bridge's package name.

Four current crate archives omit conventionally named license files. The
offline `overrides.json` records their exact version, SPDX expression, source
commit, source URLs and SHA-256 of each required text. A version, commit,
license-expression or file checksum mismatch fails the release. Updating a
dependency does not silently reuse an older exception. No release-time network
download is performed for these sources.

- `cms 0.2.3`: its upstream README explicitly offers Apache-2.0 or MIT. Retain
  that declaration verbatim together with the Apache-2.0 text it references,
  retrieved from the Apache Software Foundation. This is a documented external
  source, not a fallback to the SDK's own LICENSE.
- `cosmian_crypto_core 11.0.0` and
  `cosmian_rust_curve25519_provider 1.0.0`: retain the workspace LICENSE.md at
  the exact source commit from the crate's `.cargo_vcs_info.json`. Its Licensed
  Work wording is preserved verbatim; this collector does not reinterpret it
  or grant additional rights. BUSL review warnings remain enabled.
- `r-efi 5.3.0`: the crate's AUTHORS file contains the complete MIT grant,
  copyright notices and author list. Include that original file, verified
  against the same upstream commit. Do not infer its license from its filename.

The catalog is included alongside each supplemental license set in release
packages and the generated bundle, preserving provenance for review. This is a
license-text completeness gate, not a legal compatibility determination.
