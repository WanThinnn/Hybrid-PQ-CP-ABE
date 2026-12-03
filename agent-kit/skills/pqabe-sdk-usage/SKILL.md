---
name: pqabe-sdk-usage
description: Use an installed or downloaded PQ-CP-ABE SDK in C/C++, Python, Node.js or browsers, including native static/shared linking and runtime troubleshooting. For SDK consumers, not SDK source development or release maintenance.
---

# Use the PQ-CP-ABE SDK

Work in the user's application project. Read its instructions and preserve existing files. Inspect this skill's `manifest.json` for the bundled SDK version when present, then verify the actual installed package/native runtime version before selecting an API. Do not assume a stable package has development-only APIs.

Read only the relevant reference:

- [Native SDK linking](references/native.md): prebuilt C/C++ consumers on Windows MSVC, Windows MinGW-w64, Linux and macOS, static versus shared libraries and runtime deployment.
- [Python and JavaScript](references/bindings.md): package installation, object-API examples, Node/browser assets and file handling.
- [Security and troubleshooting](references/contracts.md): key ownership, schemes, signatures, trust, encoding and error handling.

Use the current host's shell, compiler and paths. Do not assume a source checkout, Makefile, RTK, a personal home directory or a global agent configuration. Prefer the already-installed SDK. Do not rebuild native dependencies merely to run an example.

Keep binary outputs and matching headers/wrappers from one SDK build together. For new code prefer the documented object APIs. Verify both a successful round trip and policy denial; for signing also check tamper rejection and explicit trust. A successful import or printed version checks loading only.

Do not change the application's authorization rules, distribute master secrets, weaken verification or install/configure tools globally to make an example pass. Package installation or this skill does not authorize publication, deployment or sending credentials/data elsewhere.
