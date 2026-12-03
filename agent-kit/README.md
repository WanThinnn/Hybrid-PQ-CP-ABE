# SDK agent kit

This bundle helps an AI coding assistant use the installed PQ-CP-ABE SDK. It is for SDK consumers, not for modifying the SDK source or publishing releases. The generated `manifest.json` records the SDK version shipped with this bundle.

Export into an application project:

```sh
python -m pq_cp_abe agent-kit export ./my-project
npx @wanthinnn/pq-cp-abe agent-kit export ./my-project
```

The Python distribution also provides `pq-cp-abe-agent-kit export ./my-project`, which does not load native crypto libraries. With a downloaded SDK ZIP, copy `agent-kit/skills/pqabe-sdk-usage/` into the application's `.agents/skills/` directory manually. Do not replace the application's own `AGENTS.md`.

Export creates `.agents/skills/pqabe-sdk-usage/` only in the chosen project. It refuses an existing destination and never configures agents globally. Review an existing skill before upgrading it. No installation hook runs this command automatically.

Agents that support project-local skill discovery can load `SKILL.md`; for other tools, point the agent at that file explicitly. Discovery is tool-dependent. No particular editor, drive, username or personal configuration is required.
