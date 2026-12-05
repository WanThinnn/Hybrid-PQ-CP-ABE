# Project instructions

Applies to this repository on any supported host. Keep the user's current request as the scope of work. Resolve repository-relative paths from the directory containing this file, regardless of the checkout's name, drive or user account.

## Commands and workspace boundaries

- These instructions are self-contained; no personal home-directory configuration is required. When `rtk` is available, prefix shell commands with it and use `rtk proxy <command>` for raw output. Otherwise run the underlying command directly. Do not install RTK just to follow these instructions. An explicit command policy supplied by the current user/session takes precedence.
- Detect the current OS, shell and available interpreters/toolchains. Use repository-relative paths and the host's actual environment; do not assume a particular drive, username, virtual environment or developer-tool installation directory.
- Treat `vendor/` as read-only unless the user explicitly requests a vendor change. Exclude it from recursive edits, formatting, punctuation replacement, cleanup and dependency updates. Reading vendor code for diagnosis is allowed.
- Preserve existing working-tree changes. Review diffs before undoing anything; revert only changes made for the current task.
- Avoid repository-wide replacement by default. Identify the authored source files first. Exclude generated output, dependencies, virtual environments, caches and nested repositories unless they are part of the request.
- If present, `pq-cp-abe-web/` is a separate Git repository. Inspect its status/diff independently. If absent, complete applicable source-doc checks and report website validation as unavailable; use another checkout only when its location is known. Do not assume every clone includes it. Local documentation work does not authorize commits, pushes, tags, publication or deployment.
- Do not expose `.env`, private keys, passwords, tokens or real user profiles in logs, examples or screenshots. Use synthetic fixtures for tests.
- Keep builds incremental. Do not run `make clean`, `make clean-deps`, vendor refresh or remove build output merely to start a routine task.

## Project map and sources of truth

| Area | Read or edit here |
| --- | --- |
| Native library, CLI and public C ABI | `src/`, `include/hybrid_pq_cp_abe/`, `docs/native/` |
| SDK-owned Rust/Go bridges | `bindings/ffi/{rabe,circl,covercrypt,pqc-underskrift}/` |
| Python and JavaScript/WASM | `bindings/python/`, `bindings/wasm/`, `bindings/npm/`, `docs/bindings/` |
| Vault secrets engine | `plugins/vault/`, `docs/integrations/vault.md` |
| Build and packaging | `Makefile`, `Makefile.wasm`, `configure`, `scripts/`, `.github/workflows/` |
| Canonical documentation | `docs/`; release history in `release_notes/` |
| Distributed consumer skill | `agent-kit/`; Python/npm exporters and SDK packagers share this source |
| Website generator/navigation | `pq-cp-abe-web/scripts/sync_docs.py`, `pq-cp-abe-web/zensical.toml` |
| Internal plans and audit evidence | `docs/plan/`; excluded from the public website |

Check implementation, declarations and current tests when a document and runtime disagree. Record discrepancies instead of silently changing a security contract. Plans and old acceptance logs are historical evidence, not proof that current binaries passed. For signature-plan status, read the current-state section of `docs/plan/digital-signature/full-plan.md`, not only its older checkboxes. A plan's task-specific limits do not automatically restrict unrelated user-authorized work.

## Documentation conventions

- Keep maintained explanations in canonical source files, not generated `pq-cp-abe-web/docs/` or `site/`. The sync script also imports binding/Vault guides, release notes and published benchmark data; fix their source when generated wording is wrong.
- Public docs use English. Respond in the language of the user's current question, whatever that language is, unless the user explicitly requests another language; do not assume Vietnamese. Use `-` instead of the Unicode em dash (U+2014) in authored prose. This style preference does not authorize rewriting third-party documents.
- Keep `title` and `icon: lucide/...` frontmatter appropriate to each page. Navigation groups derive their icon from the first page. Use useful alt text for images and accurate screenshot captions.
- Match the Technical background navigation: overview, post-quantum explanation, scheme comparison and benchmarks at `docs/architecture/`; theory under `theory-and-standards/`; libraries, applications and the CPQA detail under `applications-and-implementations/`. Demo images live in `docs/architecture/img/`.
- Keep the SDK Documentation hub at `docs/sdk/README.md`. Main Python/JavaScript tutorials use the object APIs; functional APIs remain in references and compatibility workflows. Keep examples alongside their guide rather than duplicating implementations across example landing pages.
- Update relative links, navigation and source-to-web aliases when moving pages. SDK/native reference mirrors share canonical native content but retain separate routes and sidebars. Some web routes are generated, notably `native/build-from-source.md` from `docs/native/build.md`.
- Use `{{ beta_version }}` and `{{ beta_python_version }}` where the sync script supports dynamic development-version labels. Read `VERSION` and `VERSION-DEV`; do not bake the current beta into download tables or artifact examples that should update automatically.
- Cite original papers, institutional publications and project-owned documentation for technical claims. Distinguish a research construction, library implementation, published deployment and related demo. CPQA is the author's integration example with a server-mediated access path.
- Do not claim FIPS/ETSI certification, complete standard-profile conformance, production readiness, universal PDF-reader support or independent SDK adoption without specific evidence. Keep CoverCrypt paper references as links, including `https://eprint.iacr.org/2025/544`, rather than embedding local paper files.

## Cryptographic and compatibility contracts

- AC17 (FAME) and TKN20 are classical ABE. CoverCrypt's quantum-resistant encapsulation depends on its mode; this integration uses ML-KEM-768. Adding ML-DSA or hybrid TLS does not make classical ABE confidentiality post-quantum.
- Keep native/legacy defaults distinct from modern binding defaults. Preserve existing C ABI signatures, error codes, V1/V2 readers and V2 writer behavior unless the user requests a compatibility change. Explicit parameterized APIs select V3; older SDKs cannot read it.
- Preserve raw-key versus Base64 buffer/file encodings and allocator ownership. Public byte outputs use `freeBuffer` from the same library; signature/profile handles have their own free functions. Follow NULL/0, non-aliasing and failure-output contracts.
- Fail closed on invalid parameters, unsupported policies, malformed data and verification failures. Do not retry with weaker crypto, discard policy conditions or return unverified plaintext to make a flow succeed.
- Separate ABE authority secrets, server/agency signing keys and each user's signing identity. Client-only signing secrets must be created in the client process. A profile or certificate extraction alone does not establish identity or trust.
- Distinguish legacy signed payloads, detached signatures, embedded PDF/CMS signatures and opaque ciphertext envelopes. PDF document APIs are explicit; do not reinterpret legacy calls or promise DOCX support.
- Pin verification trust explicitly. Preserve certificate, revision, offline-CRL and key-format limits. Signature verification is separate from persistent atomic replay admission. An untrusted server handling opaque ciphertext does not attest its plaintext.
- Pair bindings with matching native/WASM exports and feature versions. Do not assume a stable published package contains source-only development features.
- Retain license attribution and distribution notices. Vault packages have their own license/source guide; CoverCrypt BUSL-1.1 production conditions still matter when included through the native library.

## Build, release and evidence

- Manual `release.yml` dispatch creates tested Actions artifacts only. GitHub SDK publication follows the release helper/tag path. Other publishing workflows default to `publish=false`; real publication requires the explicit publishing path.
- `VERSION` selection alone does not publish. `VERSION-DEV` builds stay artifact-only. npm/PyPI development builds consume the successful SDK run via `sdk_run_id`, from the same commit and version, with checksum and embedded-version checks intact.
- Keep artifact names, embedded `VERSION`, package metadata and summaries consistent with the selected version file. Python package versions may use normalized PEP 440 spelling.
- Use the configured x64 MSVC developer environment for Windows source builds; MSYS2 supplies supporting tools, not a replacement compiler for the core. Keep `/MD` runtime policy. Check optional OpenSSL capabilities instead of forcing an unrelated installation/upgrade.
- Keep native dependency fingerprints/output verification, platform-specific hardening and runtime linkage intact. Compiler flags or a successful build alone do not prove binary mitigation, constant-time behavior or release acceptance.
- Run checks appropriate to the changed layer using the skills below. Report what passed, skipped or could not run, including platform/toolchain limits. Use real extracted package smoke checks when changing packaging. Do not rerun full crypto builds for prose-only edits.

## CI/CD maintenance required for every change

All repository GitHub Actions workflows live in `.github/workflows/`. For every modification or update, including source, bindings, tests, dependencies, build scripts, packaging and documentation, assess the impact on CI/CD before considering the work complete. Update affected workflows and their supporting scripts/tests in the same change when needed. A successful local run alone does not establish that the change works on GitHub-hosted runners.

- Read the affected workflow files and trace the actual commands into Make targets, scripts and tests. Check triggers and path filters as well as jobs: a test that is never selected does not cover the change. New or moved files, renamed tests and new feature surfaces must be covered by the appropriate workflow when applicable.
- Keep runner OS/architecture matrices, shell syntax, working directories, toolchain/runtime versions, dependency installation, environment variables, optional-capability probes, caches and build ordering consistent with the changed implementation. Do not rely on local PATH entries, preinstalled personal tools, cached outputs or untracked files. Preserve Windows MSVC/CGO separation and explicit failure propagation in PowerShell steps.
- Follow changes through the full producer/consumer chain: native/WASM exports, test fixtures, SDK ZIP contents, checksums, version metadata, artifact names, SDK run selection, wheel/npm/Vault staging and installed/extracted-package smoke tests. Update both sides when an interface or artifact changes.
- Preserve least-privilege permissions, trusted publication environments, source-commit/version/checksum validation and artifact-only defaults. Do not bypass tests, weaken verification or enable publication to make CI pass. A maintenance request does not authorize dispatching publishing jobs, pushing tags or publishing packages.
- Run the relevant local checks from the workflows when the host supports them. For workflow wiring changes, run `tests/test_workflow_compatibility.py` and the affected SDK-input, version, package, cache or release-helper regressions listed by `pqabe-packaging`; validate changed YAML and embedded shell syntax with available tools. Runtime/package changes also require the appropriate real-binary or extracted/installed-package checks. Prose-only changes do not require full crypto builds.
- In the final report, identify the affected workflows, any updates made, checks passed and checks skipped or unavailable. If no workflow update is needed, state why the current wiring covers the change. Distinguish local validation from actual GitHub Actions results; report an Actions result only after inspecting the matching run and commit. Do not claim that a future push cannot fail.
- Keep the inventory below synchronized whenever workflows, triggers, inputs, jobs or artifact/publication behavior change. These descriptions are a map; the current YAML and called scripts remain the execution source of truth.

### Workflow inventory and execution

Use GitHub's **Actions** tab, select the workflow by its display name below, then **Run workflow** to dispatch a manual run on the intended branch/tag. The workflow must be available for manual dispatch in GitHub. Select the exact source ref and inputs deliberately. CLI equivalents use `rtk proxy gh workflow run <file> --ref <ref> -f <input>=<value>`; placeholders must be replaced, and these examples describe invocation rather than authorize running it. Inspect the resulting run's jobs, logs, summary and **Artifacts** to verify the selected commit and outputs.

#### `.github/workflows/release.yml` - Release Library

- **Triggers:** pushes of `v*` tags, GitHub Release `published` events, and `workflow_dispatch`. It does not automatically build ordinary branch pushes or pull requests.
- **Manual inputs:** `version_file=VERSION|VERSION-DEV`, default `VERSION-DEV`, and `windows_cet=false`. Setting `windows_cet=true` opts MSVC core/CLI linkage into the CET marker and requires it in build/package checks; full mixed-runtime Shadow Stack enforcement acceptance remains separate. Manual dispatch always produces Actions artifacts only, even when selecting `VERSION`.
- **Execution:** `license-compliance` validates the version/tag, workflow wiring, SDK inputs, version headers, unified test target (GNU Make graph regressions reject dependency/SDK builds from native test commands), optional OpenSSL handling, package helpers, licensing, dependency-cache regressions and read-only Crypto++ layout/extracted source-package checks; it generates the license bundle. The dependent `build` matrix builds source on Ubuntu 22.04 x86_64, Windows 2022 x86_64 (MSVC), macOS 15 Intel x86_64 and macOS 15 arm64. Jobs configure Python 3.12, Go from the CIRCL module and stable Rust, build dependencies/libraries, validate packaging/configure/CLI behavior, run `make tests -j4` with required OpenSSL capabilities, and exercise the C17 documentation example against the packaged SDK. Native jobs also build `cryptest.exe` against the staged Crypto++ static archive with `scripts/test-cryptopp.py`, run its `v` validation and `tv all` vectors from copied `TestData`/`TestVectors`, and retain the executable, fixtures and logs in `cryptopp-tests-<platform>-<arch>-v<version>` artifacts even on failure. Windows also runs native cache regressions and checks dependency hashes, headers and runtime linkage. Both macOS jobs run native export/signature regressions; packaging verifies the extracted ZIP's exact C/C++ exports, stack-check references, PIE, architecture/deployment target, segment permissions, dependency paths and final ad-hoc code signatures, then links/runs a C++ adapter consumer. `macos-hardening-<arch>-v<version>` artifacts retain the report/export list even when subsequent steps fail.
- **WASM dependency:** `build-wasm` waits for licensing and all native builds, downloads the Linux native signature fixture, then uses Ubuntu 24.04, Node 24, Emscripten 7.0.0 and nightly Rust to run `make wasm -j4`, `make wasm-test` and WASM packaging checks with native interoperability required. It selects Homebrew OpenSSL, probes ML-DSA/PBMAC1 support and requires real OpenSSL key/PFX exchange against the WASM runtime and extracted SDK.
- **Mitigation gates:** licensing runs portable ELF/PE/WASM checker regressions. Native security tests cover CoverCrypt environment handling under full MSVC SDL. Windows checks built/extracted PE mitigations, probes CET/process policy and MinGW CFG capability, and retains `windows-hardening-v<version>` / `windows-package-hardening-v<version>` reports. CIRCL's Go/MinGW CFG exception is recorded explicitly. WASM checks exact public/runtime exports, independent 2 GiB memory maxima, and buffer/text/call budgets against built/extracted runtimes; `wasm-hardening-v<version>` retains the reports.
- **Linux final binaries:** the native build and extracted SDK must pass ELF NX/full RELRO/NOW checks, with PIE required for the CLI. `linux-hardening-v<version>` retains both reports even if later steps fail. Licensing also runs final-wheel hardening regressions.
- **Outputs/publication:** versioned native artifacts `release-<platform>-<arch>-v<version>`, `release-wasm-v<version>`, checksums, licenses and the native signature fixture. On tag/release events only, `publish` waits for native and WASM success, verifies the complete asset set, generates `SBOM.cdx.json` and final `SHA256SUMS.txt`, then creates/updates the GitHub Release with the five SDK ZIPs, SBOM and checksums. It does not publish npm, PyPI or Vault packages.
- **How to check:** manually run with `version_file=VERSION-DEV` for an unpublished candidate. For actual SDK publication, use the explicitly authorized release-helper/tag path described in `docs/project/releases.md`; do not create a tag merely to test CI.

#### `.github/workflows/docs-examples.yml` - Test documentation examples

- **Triggers:** manual dispatch (no inputs); pushes to `main` and pull requests matching `docs/**`, `include/hybrid_pq_cp_abe/**`, `plugins/vault/docs/**`, `scripts/check-doc-examples.py`, `tests/test_doc_examples.py` or this workflow; weekly Monday at 02:30 UTC (09:30 Asia/Bangkok). Other paths, including `AGENTS.md` alone, do not trigger its push/PR checks.
- **Execution:** `prebuilt-sdk` runs on Ubuntu 22.04, Windows 2022, macOS 15 arm64 and macOS 15 Intel with Python 3.12; Windows exposes a MinGW C compiler. It compares the latest stable GitHub Release tag with root `VERSION`. When they match, `scripts/check-doc-examples.py --latest --clean-env` verifies the downloaded SDK and compiles/runs the Markdown C17 example in a clean process; Windows also checks PowerShell 5.1. It always runs `test_doc_examples.py` extraction/archive-validation tests.
- **Limits/outputs:** a version mismatch skips prebuilt integration and records the reason in the summary; it is not a successful fresh-build integration check. Fresh candidate SDK examples are tested by `release.yml`. This workflow does not build the website, build a new SDK or publish anything.
- **How to check:** open a PR touching a listed path, or dispatch this workflow manually. Use `python tests/test_doc_examples.py` for offline local checks; use the docs skill for separate website generation/link checks.

#### `.github/workflows/publish-npm.yml` - Build npm Package

- **Trigger/inputs:** manual dispatch only; `version_file` defaults to `VERSION-DEV`, `sdk_run_id` defaults to empty, and `publish` defaults to `false`.
- **Execution:** `pack` uses Ubuntu 24.04, Node 24 and Python 3.12. `scripts/prepare-sdk-input.py --platform wasm` downloads and verifies the selected WASM SDK; `bindings/npm/pack_release.py` verifies the archive/checksums, packs the npm package and tests it. It selects Homebrew OpenSSL and requires ML-DSA/PBMAC1 support plus actual PKCS#8/PFX exchange against the installed npm package; missing capabilities fail the job. It consumes an SDK rather than rebuilding WASM.
- **Outputs/publication:** uploads `npm-package-v<version>` containing the tested `.tgz`. Only `publish=true` starts the dependent `publish` job in environment `npm`, using OIDC Trusted Publishing and the exact uploaded tarball. The npm dist-tag is `next` for prerelease versions, otherwise `latest`.
- **Resource verification:** the installed package must pass WASM export/memory checks and resource-limit smokes; `npm-wasm-hardening-v<version>` retains the binary report even if a later step fails.
- **How to check:** first obtain a successful `release.yml` run from the same commit/version, then dispatch with its numeric `sdk_run_id`, matching `version_file`, and `publish=false`. `VERSION-DEV` requires the run ID and cannot publish. Stable `VERSION` may use an empty run ID to consume the existing matching GitHub Release. The input helper enforces workflow identity, successful status, source commit, checksum and embedded-version checks.

#### `.github/workflows/publish-pypi.yml` - Build Python Wheels

- **Trigger/inputs:** manual dispatch only; the same `version_file`, `sdk_run_id` and `publish=false` defaults and SDK-selection constraints as npm, but consuming native SDKs.
- **Execution:** `wheels` runs Ubuntu 22.04 x86_64, Windows 2022 x86_64, macOS 15 Intel x86_64 and macOS 15 arm64. Python is 3.12 on Linux/Windows and 3.14 on macOS; the macOS deployment target is 12.0. Each job verifies/stages its SDK and tests release staging, public exports, modern/legacy APIs, object APIs, signatures, profiles, document facade and CLI. Offline PKI tests run only when the downloaded runtime supplies the required export; a historical-runtime skip is not coverage of the newer feature.
- **Packaging/outputs:** builds platform wheels, repairs Linux dependencies with auditwheel/patchelf and macOS dependencies with delocate, validates macOS tags, and tests an isolated wheel installation across ABE schemes. Installed macOS dylibs must pass strict code-signature verification after delocate repair. Linux/macOS select Homebrew OpenSSL and Windows selects MSYS2 OpenSSL; `HCPABE_REQUIRE_OPENSSL_TESTS=1` and a capability probe require ML-DSA/PBMAC1 support before tests. For runtimes exposing offline PKI, the full offline-PKI suite also runs against the installed/repaired wheel, including real OpenSSL key/PFX interoperability. Uploads four `python-wheel-<platform>-<arch>-v<version>` artifacts only after these checks succeed.
- **Final-wheel mitigation gate:** before loading the isolated installation, `scripts/check-wheel-hardening.py` checks SDK-owned core binaries after repair: Linux NX/full RELRO/NOW; Windows ASLR/NX/high-entropy and core CFG (CIRCL retains its explicit CFG exception); macOS architecture/deployment target, segment permissions, relocatable paths, public C/C++ exports, stack-check references and strict signatures. All bundled macOS dylib signatures are verified. `wheel-hardening-<platform>-<arch>-v<version>` retains the JSON result even on failure. This gate neither rebuilds dependencies nor accepts an older SDK merely because it builds a wheel; use a matching hardened SDK candidate.
- **Publication:** only `publish=true`, after all wheel jobs succeed, enables `attach-wheels` to attach verified wheels to the existing GitHub Release and `publish` to upload them to PyPI via OIDC Trusted Publishing in environment `pypi`. These are separate jobs, both depending on `wheels`; one is not gated on the other.
- **How to check:** dispatch with the successful matching SDK run ID, matching version file and `publish=false`. For stable `VERSION`, an empty run ID selects the existing matching GitHub Release. This workflow packages the downloaded native SDK; it does not rebuild the native core.

#### `.github/workflows/publish-vault.yml` - Build Vault Plugin

- **Trigger/inputs:** manual dispatch only; `version_file` defaults to `VERSION-DEV`, `publish` defaults to `false`. There is no `sdk_run_id`: this workflow builds its own native dependencies and plugin. Runs sharing a ref are serialized without canceling the in-progress run.
- **Execution:** `build` uses Ubuntu 22.04 x86_64, Python 3.12, Go from the Vault module and stable Rust. It validates version/publication selection, tests packaging helpers and Crypto++ source-layout/extracted source-package checks, runs `make deps -j4`, tests the incremental Vault helper and Make targets, builds `make shared -j4` and `make vault`, then runs `make test-vault` against the prebuilt artifacts. It packages/verifies the result with `scripts/package-release.py --vault`.
- **Outputs/publication:** uploads `vault-plugin-linux-x86_64-v<version>` with the verified ZIP and uploads `build/logs/vault-*.log` diagnostics on failure when available. Only `publish=true` enables the dependent `attach` job to attach the ZIP to an existing GitHub Release; it does not publish to a package registry. Publication requires `VERSION` and the source commit of its matching release tag.
- **ELF verification:** the Go/CGO builder uses PIE and external linking with RELRO/NOW/NX. Both built and extracted plugin/core must pass the ELF gate before upload; `vault-hardening-v<version>` retains build/package reports. The executable must be PIE, and both binaries must have a non-executable stack and full RELRO/NOW.
- **How to check:** dispatch with `version_file=VERSION-DEV` and `publish=false`. This exercises the Linux Vault/Docker integration independently of the SDK release matrix; a native SDK build alone does not validate Vault.

### Selecting CI coverage for a change

- Native core, public headers, FFI, crypto or shared test/build changes: inspect `release.yml`, then all affected npm/Python/Vault consumers. Native/WASM fixture or ABI changes must remain compatible across producer and consumer jobs.
- WASM/JavaScript or npm packaging: inspect `release.yml` (`build-wasm`) and `publish-npm.yml`. Python bindings/wheel staging: inspect `publish-pypi.yml` and its native SDK producer. Vault changes: inspect `publish-vault.yml` and shared build/license handling in `release.yml`.
- Documentation/example changes: inspect `docs-examples.yml` path filters and both its stable-SDK checks and the fresh-SDK checks in `release.yml`. Website validation remains a separate local workflow under the docs skill; no website deployment workflow is currently present here.
- Workflow, version, licensing, dependency-cache or artifact-layout changes: inspect every consuming workflow and the corresponding regression tests. Ordinary push/PR coverage is currently limited to the filtered documentation workflow; if the task requires automatic coverage for another surface, add the appropriate safe check trigger/job rather than assuming the manual/release jobs run on push.
- Agent-instruction prose alone: review this inventory against current YAML; no build or publishing-job change is needed unless the instructions alter the intended CI behavior. Report that scope explicitly.

## Project skills

Read the relevant `SKILL.md` before using its workflow. These are repository-local skills; use their paths if the client has not auto-discovered them. Do not load all skills for every task.

| Skill | When to use | Path |
| --- | --- | --- |
| `pqabe-docs` | Edit documentation, navigation, screenshots, references or local web generation | [.agents/skills/pqabe-docs/SKILL.md](.agents/skills/pqabe-docs/SKILL.md) |
| `pqabe-sdk` | Change SDK behavior, compile C/C++ with static/shared libraries, or run Python/JavaScript/WASM consumers | [.agents/skills/pqabe-sdk/SKILL.md](.agents/skills/pqabe-sdk/SKILL.md) |
| `pqabe-packaging` | Change build scripts, dependency caches, artifacts or release workflows | [.agents/skills/pqabe-packaging/SKILL.md](.agents/skills/pqabe-packaging/SKILL.md) |
