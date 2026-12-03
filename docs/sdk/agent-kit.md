---
title: AI coding assistant skill
description: Export version-matched SDK usage guidance from a Python, npm or native SDK distribution into an application project.
icon: lucide/bot
---

# AI coding assistant skill

SDK distributions include a `pqabe-sdk-usage` skill for an application's coding
assistant. It covers prebuilt C/C++ linking, MSVC and MinGW-w64 differences,
Python, Node.js/browser WASM, key ownership and runtime troubleshooting.
It does not require the SDK source checkout or the author's machine settings.

## Python package

After installing a compatible wheel, export into your application project:

```sh
python -m pq_cp_abe agent-kit export ./my-project
```

The wheel also provides a standalone exporter that does not load native crypto
libraries. Use it if your Python environment cannot yet load the SDK runtime:

```sh
python -m pq_cp_abe_agent_kit export ./my-project
```

Its console entry point is `pq-cp-abe-agent-kit export ./my-project`.

## npm package

From an application with the package installed:

```sh
npx @wanthinnn/pq-cp-abe agent-kit export ./my-project
```

Export does not initialize WASM. It uses resources shipped in the package.

## Downloaded SDK ZIP

The extracted native or WASM SDK contains `agent-kit/`. Copy its
`skills/pqabe-sdk-usage/` directory into your application's `.agents/skills/`.
Copy `agent-kit/manifest.json` into that skill directory too if you want its
SDK version recorded with the manually installed skill. Keep the references
folder with `SKILL.md`.

## Discovery and upgrades

The export commands create `.agents/skills/pqabe-sdk-usage/` beneath the selected
project. They refuse an existing skill, including an empty directory, and do
not modify the project's `AGENTS.md` or global agent settings. pip/npm install
does not export or activate a skill automatically.

Agents supporting project-local skills can discover it. For another tool,
instruct the assistant to read `.agents/skills/pqabe-sdk-usage/SKILL.md` and
the relevant linked references. Automatic discovery depends on that tool.

The exported `manifest.json` records the SDK version bundled with the skill.
Verify the actual application runtime version too. For upgrades, review and
back up any local skill edits before replacing that directory deliberately.
Older package releases do not gain this command retroactively.
