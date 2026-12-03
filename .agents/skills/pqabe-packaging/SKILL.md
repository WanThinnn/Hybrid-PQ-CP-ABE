---
name: pqabe-packaging
description: Maintain this project's native or WASM build configuration, dependency cache, SDK artifacts, npm/PyPI/Vault packaging and GitHub Actions release wiring. Use for build and distribution changes, without implying authorization to publish.
---

# Maintain builds and packages

Resolve source paths from the repository root containing `AGENTS.md`. Use the current host's shell and configured tools. Command examples use `rtk`; if it is unavailable and the session does not require it, omit `rtk proxy` (or `rtk` for direct wrappers). `python` means a compatible interpreter in the selected environment; use `python3` where appropriate. No personal machine configuration is required.

Read `AGENTS.md`, `docs/native/build.md` and `docs/project/releases.md`. Inspect the affected Makefile, builder, packager and workflow before editing. For artifact consumption, trace `scripts/prepare-sdk-input.py`; for archive layout, trace `scripts/package-release.py` and the binding's staging/packaging helper.

## Separate check/test from publication

- `release.yml` manual dispatch is artifact-only. The CLI release helper's tag path triggers actual SDK publication; invoking that path requires a user request to publish.
- npm, PyPI and Vault workflows default to `publish=false`. Keep every real publication/attachment job behind its explicit gate. Selecting `VERSION` is not consent to publish.
- Read `VERSION`/`VERSION-DEV`. Development builds stay artifact-only. Carry the resolved version through build configuration, filename, embedded `VERSION`, artifact name, package metadata and run summary. Python's PEP 440 version normalization is expected.
- Development npm/PyPI packages consume a successful SDK run ID from the same source commit and selected version. Preserve workflow identity, success status, SHA-256 and embedded-version checks. Stable release input is a separate supported path.
- Test candidate archives and installed wheel/tarball contents. Retain checksums, required runtime dependencies, headers and license/source notices, including Vault MPL source information and CoverCrypt conditions.

## Preserve platform and cache contracts

Use configured toolchains. Windows native core uses x64 MSVC and `/MD`; Go/CGO components may use MinGW. Keep their flags and runtime requirements separate. Probe optional OpenSSL features through `scripts/check-openssl.py` and existing configure logic rather than unconditionally upgrading Chocolatey packages.

Dependencies stage under `build/deps/<platform>/`. Fingerprints account for sources, configuration, flags and toolchain; staged-output records detect missing or modified files. Preserve readiness ordering, no-op timestamps and the shared job budget. Do not disable checks or delete outputs to hide a cache bug. `vendor/` stays read-only.

Read the relevant report in `docs/plan/security-audit/` for hardening work. Preserve mixed-language runtime linkage, public exports and platform-specific flags. Local PE/ELF findings do not establish macOS/WASM or release-runner acceptance. Inspect the final binary when claiming mitigation coverage.

## Select checks

| Surface | Root test files |
| --- | --- |
| Workflow gates and SDK inputs | `tests/test_workflow_compatibility.py`, `tests/test_sdk_input.py` |
| Archive layout and versions | `tests/test_release_package.py`, `tests/test_version_header.py` |
| Release helper | `tests/test_release_script.py` |
| Dependency cache/build | `tests/test_native_dependency_cache.py`, `tests/test_configure.py`, relevant platform tests |
| Attribution/source notices | `tests/test_license_metadata.py`, `tests/test_license_generator.py` |

Run a selected file using `rtk proxy python tests/<file>.py`, after inspecting prerequisites. Extend regression coverage when behavior changes. Validate changed shell/PowerShell/YAML syntax with an available parser. For runtime/package changes, build the affected candidate and run smoke/tests against the extracted archive or installed package, including documented native examples where relevant.

Finish with diffs and vendor-status checks. Report artifacts and validation limits. Do not commit build products, replace tags, push, attach release assets or publish packages unless the user requested that operation.
