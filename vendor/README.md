# Maintainer-managed vendored source

These directories contain ordinary tracked source, not Git submodules. A normal
clone of the main repository already has everything needed by `make deps`.
Upstream URLs and the exact imported commits are pinned in `upstreams.json`.
CIRCL is the complete `cloudflare/circl` repository: its TKN20 implementation
also imports packages outside the upstream `abe/` directory.

The maintainer's private Git databases live under the main repository's
`.git/vendors/<name>.git`. They retain upstream history plus a local integration
branch. There is intentionally no `.git` marker inside a source directory, so
the main repository continues to discover new vendor files normally.

Initialize these databases once on the maintainer's machine (requires Git,
Python 3 and network access):

```sh
python scripts/vendor.py init
python scripts/vendor.py status
```

Initialization fetches the pinned upstream commit and records the existing
vendored snapshot and local patches in a private commit. It does not checkout,
reset or replace any source file, change the main repository's index, or push
anything. Running init again leaves an initialized database alone.

To inspect one vendor using normal Git commands scoped to its private database:

```sh
python scripts/vendor.py git cover_crypt status
python scripts/vendor.py git cover_crypt log --oneline -5
python scripts/vendor.py git cover_crypt remote -v
```

Do not use plain `git pull` after changing into a vendor directory: with this
layout Git discovers the **main** repository. Use the helper instead.

## Crypto++ Modern (optional vendor)

The SDK selects the original Crypto++ 8.9.0 (`vendor/cryptopp/`) by default.
`vendor/cryptopp-modern/` is an optional upstream reference only, **not**
selected or substituted automatically. The Crypto++ 8.9.0 checkout is being
reorganized into flat `vendor/cryptopp/include/*.h` headers and grouped
`vendor/cryptopp/src/*` implementation files. Consumers must continue to use
staged `<cryptopp/...>` headers rather than include the vendor directory
itself. Migration phases P0-P2 have passed source/layout checks. GNU Make
metadata has passed dry-runs; Windows x64 MSVC Release static/DLL/cryptest
builds, header staging and warm-cache checks pass. Crypto++ validation passes,
and its all-vectors run reports 18,540 tests with zero failures. Real Linux/macOS
and WASM builds, full SDK/package regressions and hosted CI acceptance remain pending
under P5-P7; see `docs/plan/cryptopp-migrate/migration.md` and
`vendor/cryptopp/UPSTREAM.md` for the latest gates and provenance.

To use the modern fork, users must manually adapt SDK dependency build
scripts and verify compatibility; migration to a grouped layout does not
switch cryptographic implementations.
If this directory was cloned with its own `.git`, run the following once from
the SDK root to preserve its Git history and initialize the private database:

```sh
python scripts/vendor.py adopt cryptopp-modern
python scripts/vendor.py init cryptopp-modern
python scripts/vendor.py status cryptopp-modern
```

If the source directory has no embedded `.git`, omit `adopt`.

## Update workflow

### PQC PDF signing fork (`pqc-underskrift`)

`vendor/pqc-underskrift/` tracks the maintainer fork at
`https://github.com/WanThinnn/pqc-underskrift.git`, **not** the original
`kushaldas/underskrift` repository. It follows the same ordinary-source,
private-Git-database workflow as the other vendors; no Git submodule is used.
If the source was cloned directly into `vendor/` and still has its own `.git`
directory, adopt it **once** before initializing. This moves the existing Git
metadata (without deleting it) to `.git/vendors/pqc-underskrift.original.git`
and leaves all working files unchanged:

```sh
python scripts/vendor.py adopt pqc-underskrift
```

```sh
python scripts/vendor.py init pqc-underskrift    # once per maintainer machine
python scripts/vendor.py status pqc-underskrift
python scripts/vendor.py pull pqc-underskrift    # fetch/merge the fork's default branch
```

`pull` updates the vendored source locally and records the new pinned commit;
it does not push to either repository. Review and commit the resulting files
in the main project. Updates to the original `kushaldas/underskrift` must first
be brought into the fork separately.

### RABE fork (`rabe`)

`vendor/rabe/` tracks the maintainer fork at
`https://github.com/WanThinnn/rabe.git`. It uses the same ordinary-source,
private-Git-database workflow as the other managed vendors.

If `vendor/rabe/` was cloned directly and still contains its own `.git`
directory, adopt it once before initialization:

```sh
python scripts/vendor.py adopt rabe
python scripts/vendor.py init rabe
```

Routine synchronization then uses:

```sh
python scripts/vendor.py status rabe
python scripts/vendor.py pull rabe
python scripts/vendor.py snapshot rabe -m "Describe local RABE changes"
python scripts/vendor.py push rabe
```

`pull` follows the fork's default branch (currently `master`) and updates
the pinned commit in `vendor/upstreams.json`. `push` is enabled for this
maintainer-owned fork, but still refuses dirty or diverged history and never
pushes the main SDK repository.

To pull the default upstream branch automatically for every initialized vendor:

```sh
python scripts/vendor.py pull
```

Or pull just one:

```sh
python scripts/vendor.py pull cover_crypt
```

This discovers each repository's default branch from upstream HEAD, then fetches
and merges it into the local integration branch. Local commits are retained.
It stops at the first dirty worktree or merge conflict; earlier successful
merges remain for review. Nothing is automatically pushed. This is a
maintainer command; builds continue to consume the checked-in source.

For controlled updates to a particular release, use the explicit workflow below.

1. If local integration code changed, record it in the private vendor history:

   ```sh
   python scripts/vendor.py snapshot cover_crypt -m "Describe local integration changes"
   ```

2. Merge an explicit upstream tag, branch or commit:

   ```sh
   python scripts/vendor.py update cover_crypt --ref <upstream-tag-or-commit>
   ```

   The helper refuses dirty vendor worktrees. The first update expands the
   shallow initial history. A normal Git merge retains the integration commit;
   conflicts are left for the maintainer to resolve. To abort that merge:

   ```sh
   python scripts/vendor.py git cover_crypt merge --abort
   ```

   After a successful update, the helper records the new upstream SHA in
   `upstreams.json` and the vendor's `UPSTREAM.md`. Review any release/version
   labels in that attribution file as part of the update.

3. Review the main repository's vendor diff, then rebuild and test:

   ```sh
   git diff -- vendor
   make deps -j8
   make -j8
   make test -j8
   ```

4. Commit the reviewed source and manifest in the **main** repository, then push
   that main-repository commit using your normal workflow. The private
   `.git/vendors/` databases are local maintenance state, not files to add.

Pull and update operations never push to registered repositories. The explicit
`push` command is enabled only for approved maintainer-owned forks and still
requires a clean, non-diverged vendor history. Other contributors and CI do
not need to initialize these databases.
