---
name: pqabe-sdk
description: Maintain PQ-CP-ABE native and FFI contracts, Python or WASM APIs, Vault behavior, document signatures and user profiles with compatibility-aware verification. Use for implementation changes and compiling or running C/C++, Python and JavaScript consumers rather than prose-only work.
---

# Maintain SDK contracts

Resolve source paths from the repository root containing `AGENTS.md`. Use the current host's shell and configured tools. Command examples use `rtk`; if it is unavailable and the session does not require it, omit `rtk proxy` (or `rtk` for direct wrappers). `python` means a compatible interpreter in the selected environment; use `python3` where appropriate. No personal machine configuration is required.

Read the root `AGENTS.md`, then the contract pages for the affected feature:

| Change | Starting references |
| --- | --- |
| ABE, modes, encodings and parameters | `docs/architecture/scheme-comparison.md`, `docs/native/parameters.md` |
| Binding methods and ownership | `docs/bindings/python/api.md`, `docs/bindings/wasm/api.md`, `docs/sdk/reference/errors.md` |
| Provisioning and authority lifecycle | `docs/sdk/guides/authority-and-keys.md`, `docs/sdk/guides/user-key-provisioning.md` |
| PDF, CMS, certificates, key formats and profiles | Relevant guides in `docs/post-quantum-digital-signature/` |
| Replay admission | `docs/post-quantum-digital-signature/replay-protection.md`, `examples/python/ciphertext_replay_guard.py` |
| Vault | `docs/integrations/vault.md`, `plugins/vault/README.md`, relevant `plugins/vault/docs/` guide |

## Build and run consumers

For a beginner using a downloaded SDK without rebuilding it, start with [Use a prebuilt native SDK](references/use-prebuilt-sdk.md). It covers MSVC static/shared consumers, MinGW-w64 DLL consumers, Unix linking and runtime deployment, including the unvalidated GNU/static combination.

For native static/shared linking, Python wheel/editable runtime loading, Node/npm, browser assets or source WASM builds, read [Build and run SDK consumers](references/build-and-run.md). It includes portable commands and the Windows static-core/CIRCL runtime distinction. Follow only the route needed for the current task.

## Trace before changing

Follow the public header through `src/`, the SDK-owned bridge under `bindings/ffi/`, and the Python/WASM wrapper. Read vendor sources only as needed; do not change them without an explicit vendor request. Public interfaces and tests decide actual behavior; do not implement an old plan as if it were a new user instruction.

Preserve C ABI/export names, defaults and V1/V2/V3 compatibility. Distinguish raw keys, Base64 buffer/file layers, opaque signing handles and parameter-specific keys. Keep error domains mapped at the public boundary; prevent exceptions/panics crossing C ABI boundaries. Match the allocator/free function and keep failure outputs empty per the API contract.

Do not share authority/server signing secrets with users. Verify whether a provisioning call runs on the server or client. Select trust anchors, expected algorithms and metadata from trusted configuration. Preserve verification before output release and document-file overwrite refusal. Do not alter legacy writer behavior incidentally.

Changes to a public capability may affect native CLI, Python, JavaScript/TypeScript, WASM exports, Vault, packaging and docs. Inspect each caller and update the surfaces relevant to that capability. Do not silently emulate missing native exports in a binding paired with an older binary.

## Verify behavior

Use existing tests for the affected contract and add regression cases for real bugs. Cover success plus policy denial, tampering, truncation, invalid selectors/lengths, mismatched keys/certificates and legacy compatibility as applicable. Choose tests that distinguish correct behavior from the reported failure.

- Native core: configured `rtk make test -j8`; see `docs/native/build.md`. Focused tests live in `tests/` and `tests/cpp/`.
- Python: `bindings/python/tests/` covers object APIs, documents, profiles, exports and offline PKI. Use the interpreter/native library matching the candidate build.
- WASM: `rtk make wasm-test -j8` with configured Emscripten/Rust/Go tools; inspect `tests/wasm/` and `bindings/wasm/` for focused checks.
- Vault: Linux `rtk make test-vault -j8` uses the shared core and Docker Vault service; inspect prerequisites before running.

For ABI/serialization or crypto changes, test real matching binaries, not only wrapper mocks or syntax checks. Keep expensive rebuilds proportional to the changed layer. Report skipped OpenSSL or unavailable platform checks separately from passing SDK tests. Do not declare release acceptance from one platform or a successful build.

Update matching guides/references and any active implementation log affected by the task. Preserve historical evidence and label new validation with its actual environment and results.
