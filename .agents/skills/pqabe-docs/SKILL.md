---
name: pqabe-docs
description: Maintain this project's canonical Markdown, technical references, screenshots and Zensical website navigation or generation. Use for documentation work, not native crypto implementation.
---

# Maintain PQ-CP-ABE documentation

Resolve source paths from the repository root containing `AGENTS.md`. Use the current host's shell and configured tools. Command examples use `rtk`; if it is unavailable and the session does not require it, omit `rtk proxy` (or `rtk` for direct wrappers). `python` means a compatible interpreter in the selected environment; use `python3` where appropriate. No personal machine configuration is required.

Read the repository `AGENTS.md`. Paths below are relative to the library root unless a working directory is specified.

## Find the maintained source

Read the affected guide and its linked API/contract pages. `docs/sdk/README.md` maps the SDK; `docs/native/parameters.md` defines wire-format and encoding limits. `docs/plan/` contains internal plans and historical reports and must stay excluded from public sync.

The nested `pq-cp-abe-web/` repo uses Zensical. Inspect `scripts/sync_docs.py` there before changing generated content. It copies canonical docs, imports binding/Vault guides, produces What's New/benchmark pages and expands SDK reference mirrors. Edit the maintained input, then regenerate. Do not hand-edit generated pages or copy them back over canonical source.

For page moves, update canonical relative links and `zensical.toml`. Account for `WEB_PAGE_ALIASES`, including `native/build.md` becoming `native/build-from-source.md`. Keep SDK and Native Building routes distinct when they mirror one reference. Check fragment IDs and image targets as well as page paths.

## Content decisions

- New Python/JavaScript examples use the documented object API where it exists. Check public declarations and matching feature versions before inventing snippets.
- Keep stable versus source-only features explicit; read both version files. The sync script renders `{{ beta_version }}` and `{{ beta_python_version }}`. Update generator templates when generated prose violates the project's writing style.
- Use primary citations. Preserve distinctions between the TKN20 paper, CIRCL implementation, Portunus deployment and this SDK. Describe CPQA briefly in the applications index and keep architecture, flows and screenshots on its detail page.
- Inspect an image before adding it; use descriptive alt text and captions matching visible behavior. CPQA images belong in `docs/architecture/img/`. Preserve page icons and navigation ordering.
- Follow the cryptographic/trust and license wording in `AGENTS.md`. A screenshot or old test log is not fresh security evidence.
- Scope text searches/replacements to authored sources. Exclude `vendor/`, generated files, caches and unrelated nested repos.

## Validate the changed surface

For source snippets, use the root offline check:

```powershell
rtk proxy python tests/test_doc_examples.py
```

From the website checkout, select its Python environment. A library-only clone may not contain this separate repo; report website checks as unavailable instead of assuming a personal path. Prefer an existing environment. If setup is needed for the requested website work, use that checkout's `requirements-docs.txt`. Windows environments normally use `.venv/Scripts/python.exe`; POSIX uses `.venv/bin/python`. Activate the environment or use its resolved interpreter path. The commands below assume the selected environment is active:

```powershell
rtk proxy python scripts/sync_docs.py
rtk proxy python -m zensical build
rtk proxy python scripts/check_links.py
```

Run relevant script tests when navigation, versions, mirrors or generators change, for example `scripts/test_sdk_navigation.py`, `scripts/test_doc_versions.py` and `scripts/test_links.py`, with the same interpreter. The navigation test imports `tomllib`, so use Python 3.11+ rather than assuming the default Python suffices. Avoid installing/upgrading packages merely for prose edits when a working environment exists.

For runnable native examples, `scripts/check-doc-examples.py --sdk <extracted-sdk> --clean-env` exercises the actual archive layout. `--archive` accepts a local candidate ZIP; `--latest` downloads the published stable SDK and requires network access. Choose the mode relevant to the task.

Check rendered pages when changing layout, icons, diagrams or screenshots. Confirm images reach built HTML and assets. Inspect diffs separately in both repos; no push or deployment is implied by a local build.
