# Validation and integration tests

Prepared regression cases in `plugin/authority/v62_test.go` cover all seven agency
selectors, metadata mismatch, separate user identities, V3 parameter selection,
required verification, trusted-document guards and explicit-mode attribute
growth. They have not been executed for this source-only update. Run the native
build and `make test-vault` on Linux when authorized; native/PDF/CMS, reload,
HTTP ACL, request limits and certificate workflow validation remain required.

## Run integration tests

From the repository root in your Linux environment (including a chosen WSL distro):

```sh
make test-vault -j8 VERSION_FILE=VERSION-DEV
```

First run `make -j8 VERSION_FILE=VERSION-DEV` and `make vault
VERSION_FILE=VERSION-DEV` once. Subsequent `make vault` calls skip plugin building
when inputs/artifact hashes match. `make test-vault` never builds the native SDK
or plugin: missing/stale artifacts produce an error requesting an explicit build.
Keep the same version selection for all commands, preferably with
`export VERSION_FILE=VERSION-DEV`. Go test may compile its own test executables;
it does not rebuild SDK dependencies or the deployed plugin.

To exercise the same HTTP suite on **real single-node Raft storage** with
Vault's default entry and request-size limits, after building the Linux plugin.
The disposable Raft listener extends only `max_request_duration` to 5 minutes so
the large CoverCrypt authority stress case is not cut off by Vault's default
90-second request deadline:

```sh
VERSION_FILE=VERSION-DEV python3 plugins/vault/tests/test_vault.py --docker --raft
# Check the 1.15.6 deployment line explicitly when needed:
python3 plugins/vault/tests/test_vault.py --docker --raft --vault-version 1.15.6
```

Only the uniquely named disposable fixture is initialized/unsealed. Its token
and single test share stay in memory; no deployment keys or volumes are used.
The fixture is removed in `finally`, including after test failures.

Compilation happens directly on Linux. First, Go tests execute the production backend
through Vault SDK `HandleRequest` with in-memory storage and the real native
library. Then Docker runs only an isolated single-node Raft service loading that build.
The HTTP test checks setup, key generation, binary encrypt/decrypt and rejected
users for AC17 (FAME)/TKN20/Covercrypt with and without ML-DSA. Backend tests also cover
Covercrypt AND/OR, signed ciphertext tampering, invalid inputs, stored-scheme
validation and obsolete signing-state removal. Native version is compared with
the selected `VERSION_FILE` (default `VERSION`). For extracted archives, the
runner uses the archive's own `VERSION`. JSON setup/growth tests cover all three encryption
modes, old/new key compatibility, signing-key continuity, persistence after
backend reload, independent mounts, malformed/duplicate dimensions and failed
storage commits. Crypto operations use real keys and ciphertexts.

Requirements beyond the normal core/Go toolchain: Python 3 and an accessible
Linux Docker daemon. The Dockerfile is runtime-only; its Vault version can be
selected using the HTTP runner's `--vault-version` argument. No plugin source
or archive is copied into the image.
Set `VAULT_RUNTIME_BASE` (or the runner's `--runtime-base`) to a Debian/Ubuntu
runtime base compatible with your build host's glibc when needed.

The Docker test uses a unique temporary container, random localhost port and
JSON configuration sent through the API. It mounts no Covercrypt JSON file and
sets no Covercrypt environment variables. It cleans up its own container and leaves existing
containers untouched. The service is for development only. Raft tests initialize
one temporary node and retain its share/token only in memory; `--docker`
without `--raft` uses Vault dev mode with the known fixture token `root`.

Additional backend tests cover bounded writes, chunk/manifest commit failures
(including commit-then-timeout), retained snapshots, corrupt/missing chunks,
retired format-2 reads with real cryptography, read-only recovery, concurrent
create-only setup, stale/wrong references and explicit signature selection.
HTTP tests include the 4/3/6/4/5/6 dimension cardinalities that previously created
a roughly 47.9-MB Base64 public key, signed/unsigned allow/deny, tamper rejection
and plugin-process reload. `make test-vault` and extracted Vault package
verification both select the Raft fixture.

The HTTP suite also exercises all seven agency signature selectors, exact
envelope metadata, identity persistence across plugin reload, independent user
signing keys, V3 with AES-128/192/256 and ML-DSA-44/65/87, required-verifier
rejection and explicit-mode CoverCrypt attribute growth. These new cases are
prepared for CI; they have not been run against native artifacts in this update.

The Go helper uses `-buildvcs=false` to avoid a Git status scan when building
from a large workspace or WSL mount, and gives the real-crypto test suite a
20-minute timeout. `go test ./...` discovers `plugin/authority/`,
`plugin/signatures/` and `plugin/signatures/native/`; do not restrict testing to
the compatibility entry-point package `./plugin`.

## GitHub workflow

`publish-vault.yml` accepts `version_file=VERSION-DEV` for development verification
artifacts (the default). Choose `VERSION` for release verification. Publishing
requires `publish=true`, `version_file=VERSION` and source matching tag
`v<VERSION>`; the existing GitHub Release must already exist. No release is
published by the local commands below or by a verification-only workflow run.

CI explicitly builds dependencies, the shared core and plugin, runs the prebuilt
`make test-vault` target, packages the selected version,
then tests the extracted archive in a fresh Raft service. The package includes
the selected version under its `VERSION` filename and the complete `docs/`
folder. The source repository's `VERSION` is never rewritten for a dev build.
Failure logs are uploaded separately.

To test a separate dedicated development mount instead:

```sh
export VAULT_ADDR=http://127.0.0.1:8201
export VAULT_TOKEN=root
export VAULT_ABE_MOUNT=abe
python3 plugins/vault/tests/test_vault.py
```

This manual mode calls setup repeatedly and replaces that mount's authority.
Do not point it at real data. The script sends its Covercrypt JSON through
setup requests. No Python packages beyond the standard
library are needed.

`tests/test_plugin.sh` and `tests/test_plugin.ps1` are compatibility wrappers
around `make test-vault`; neither copies code nor compiles inside Docker.

## Verified local integration, 2026-11-08

- Linux plugin built through `go run scripts/build-vault.go -test` in Ubuntu
  WSL against the existing v6.0.0 shared native library: all 16 backend test
  groups passed. `go test -race ./... -count=1` also passed.
- All four HTTP test methods (including their per-scheme/signature subcases
  and the large six-dimension case) passed on disposable real Raft fixtures
  for Vault **1.15.6** and **2.0.4**, without increasing entry/request limits.
- Eight release-package regression tests passed, including shipping
  `authority.md` with the matched plugin/shared runtime.
- On this Windows-mounted checkout, `GOFLAGS=-buildvcs=false` was supplied to
  the local Go build/test invocation because Go's automatic VCS status scan
  stalled. This is a local build option, not a committed dependency or a
  replacement for recording the source commit when preparing a release.

These checks did not upgrade an existing deployment or use its keys, database,
cloud storage or ciphertext. Multi-node HA, Consul storage and Enterprise seal
wrapping were not exercised. There is no claim of a completed application-level
CPQA upload/download rollout or a published library release.

[Authority](authority.md) · [Signatures](signatures.md) · [Documents](documents.md) · [Certificates](certificates.md) · [User keys](user-keys.md) · [Testing](testing.md)
