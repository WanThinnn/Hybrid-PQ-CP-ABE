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
- Public docs use English; respond in the current user's language (Vietnamese for the current conversation). Use `-` instead of the Unicode em dash (U+2014) in authored prose. This style preference does not authorize rewriting third-party documents.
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

## Project skills

Read the relevant `SKILL.md` before using its workflow. These are repository-local skills; use their paths if the client has not auto-discovered them. Do not load all skills for every task.

| Skill | When to use | Path |
| --- | --- | --- |
| `pqabe-docs` | Edit documentation, navigation, screenshots, references or local web generation | [.agents/skills/pqabe-docs/SKILL.md](.agents/skills/pqabe-docs/SKILL.md) |
| `pqabe-sdk` | Change SDK behavior, compile C/C++ with static/shared libraries, or run Python/JavaScript/WASM consumers | [.agents/skills/pqabe-sdk/SKILL.md](.agents/skills/pqabe-sdk/SKILL.md) |
| `pqabe-packaging` | Change build scripts, dependency caches, artifacts or release workflows | [.agents/skills/pqabe-packaging/SKILL.md](.agents/skills/pqabe-packaging/SKILL.md) |
