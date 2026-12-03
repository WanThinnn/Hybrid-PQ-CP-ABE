# Vault ABE plugin on Linux

For the SDK 6.2 HTTP additions, agency/user key separation, embedded PDF flows,
certificates and trust boundaries, see [signature guide](docs/signatures.md). These source
additions require a matching rebuilt native library and plugin; they have not
been runtime-validated in this source-only change.

The plugin calls the public C API in the root `include/hybrid_pq_cp_abe/`
directory and links the current `lib/libhybrid-pq-cp-abe.so`. All AC17 (FAME), TKN20,
Covercrypt, AES-GCM and ML-DSA implementations come from the main native library.
There are no copied crypto sources, private static archives or sync scripts.

## Licensing and redistribution

Read [Licensing and corresponding source](docs/licensing.md) before deploying
or redistributing the plugin. It identifies Apache-2.0 project code, MPL-2.0
Vault API/SDK source downloads, and the CoverCrypt BUSL-1.1 conditions that also
apply to the accompanying native library. Both stable and beta ZIPs include
this guide, upstream license texts and the plugin's Go manifest.

## Build on Linux

From the repository root on Linux (Ubuntu, Kali, Mint, etc.), using the normal native build toolchain:

```sh
make deps -j8
make -j8
make vault -j8
make test-vault -j8
make clean-vault
```

For development, select the version without changing the public `VERSION`:

```sh
export VERSION_FILE=VERSION-DEV
make -j8
make vault
make test-vault
```

The same version selection reaches the native core, Go tests and HTTP tests.
For release verification use `VERSION_FILE=VERSION`.

`make vault` uses the prebuilt shared core and incrementally builds only the Go
plugin on Linux. It never invokes the native dependency/core build. Run `make`
first. Unchanged headers/library, plugin sources, toolchain and configuration
reuse the plugin without replacing its artifacts. Go must satisfy
`vault-plugin-abe/go.mod` (Go's automatic
toolchain download can provide it). The plugin uses CGO and the same public
header/library output as other consumers. Docker is not part of compilation.
`make` validates native dependencies when needed. Vault commands themselves
do not invoke the native builder, regenerate headers or replace dependencies.
`make clean-vault` removes only `build/artifacts/linux/vault/`; native core,
dependency output and Go caches are retained. `make clean-deps` removes the
native dependency output for the current platform.

On Windows, enter your chosen Linux/WSL distribution first, then run the same
commands from its shell. The Makefile does not select or launch a distribution:

```sh
make
make vault
make test-vault
```

Only Linux artifacts are produced. Native Windows/macOS invocations print an
explanation and exit without compiling a plugin for the wrong platform.

Output is collected under `build/artifacts/linux/vault/`:

- `vault-plugin-abe`
- `libhybrid-pq-cp-abe.so`

Release CI also builds/tests this plugin on its Linux runner and publishes a
separate `vault-plugin-abe_linux_x86_64_v<VERSION>.zip` alongside the native SDK
packages. The archive includes both runtime files, a Covercrypt configuration
example, documentation and third-party notices. Its extracted contents are
tested against a Vault service before upload. Register `vault-plugin-abe`
inside the archive; the executable keeps its standard name.

Deploy both files together. The loader uses the plugin's own directory as a
runtime library search path. The build helper fingerprints the public headers
and native library to invalidate CGO's cache after native changes; no source
sync or global Go cache reset is needed. Native buffers are released through
the same library's `freeBuffer` function.

## Test with Vault running in Docker

`make test-vault` validates matching prebuilt artifacts, runs backend tests with
real native cryptography, then
starts an isolated Vault development service in Docker, registers the already
built Linux plugin and tests its HTTP endpoints against single-node Raft with
default entry/request limits. The runtime image contains
Vault and runtime dependencies only: it has no compiler and never builds the
plugin. The test mounts the Linux artifacts read-only, uses a random localhost
port and a unique container name, and removes only its own container afterward.
It does not touch existing Vault services or mounts.

See [Testing](docs/testing.md) for test coverage and manual HTTP testing.

## Covercrypt configuration and API

For large authorities, compact public-key transport, create-only provisioning,
encryption metadata and safe recovery, see the [authority contract](docs/authority.md).
New provisioning clients should pass `create_only=true`. Small public keys still
default to Base64; `auto` transport returns a fingerprint-bound reference above
256 KiB of raw key data. Both forms work with the existing encrypt endpoint.

Send JSON text directly with `config_json`. With Vault CLI, `@file` reads a
file on the **client**, not on the Vault server. No Covercrypt file, environment
variable or JSON volume mount is required on the server. Each mount stores its
own JSON and mode alongside its keys. Modes are `classic`, `post_quantum`, and
`hybridized` (default); `pqc=true` independently enables ML-DSA.

```sh
vault write abe/setup scheme=covercrypt config_json=@scripts/covercrypt-demo.json mode=hybridized pqc=true create_only=true
vault write abe/genkey scheme=covercrypt attributes="Department::IT Level::ADMIN"
vault write abe/encrypt scheme=covercrypt public_key="<BASE64_PK>" plaintext="aGVsbG8=" policy="Department::IT && Level::ADMIN"
vault write abe/decrypt secret_key="<BASE64_SK>" ciphertext="<BASE64_CT>" pqc_public_key="<BASE64_PQC_PK>"
```

The same endpoints accept `ac17` and `tkn20`. Genkey must use the stored
authority's scheme; decrypt reads the scheme from the ciphertext. Setup returns
`public_key`, `scheme`, `pqc`, `native_version`, `revision`, and optional `pqc_public_key`.
Covercrypt also returns `config_json` and `mode`.
Master secrets stay in Vault storage. Encrypt uses the stored signing key or
an explicit `pqc_private_key`; decrypt verifies when `pqc_public_key` is supplied.
Treat returned user keys as secrets.

### Add a dimension without replacing the authority

```sh
vault write abe/add_dimension dimension_json='{"name":"E","attributes":["present","absent"],"hierarchical":false}'
# Or: vault write abe/add_dimension dimension_json=@client-side-dimension.json
```

`dimension_json` is a single dimension object, whereas setup takes a
`{"dimensions":[...]}` configuration. Growth uses the stored authority's mode.
The endpoint returns the updated `public_key`, complete `config_json`, mode
and revision. Use this new public key for future encryption. User keys already
issued retain their old rights and can decrypt old data and new data requiring
those rights. They gain no E rights automatically. Issue a new authorized key
to grant E:

```sh
vault write abe/genkey scheme=covercrypt attributes="Department::IT Level::ADMIN E::present"
```

The MSK, PK, JSON and mode are committed together through one seal-wrapped
record or a manifest pointing to immutable chunks; signing keys are retained.
Malformed JSON, duplicate dimensions or failed
storage writes leave the existing authority unchanged. Backend reloads read
the saved state without any configuration file.

Each mount stores one authority. Calling setup again replaces it; use
`add_dimension` to grow it. Secrets from the previous plugin's storage layout
remain readable for existing genkey/signing operations. That layout did not
save JSON/mode, so growth on a legacy authority returns an explicit error;
it never guesses settings or recreates its master keys. Existing authorities
are not automatically migrated or replaced by upgrading the plugin.
The retired CPQA chunked layout is also readable without rewriting its state;
new large writes use the library's versioned format. See the authority guide
before upgrading or rolling back a deployment with existing chunked storage.

## Deploy an existing build

Set `plugin_directory` in Vault's server configuration to the absolute artifact
directory. Calculate the plugin executable's SHA-256 and register it:

```sh
vault plugin register -sha256=<SHA256> -command=vault-plugin-abe secret vault-plugin-abe
vault secrets enable -path=abe vault-plugin-abe
```

After rebuilding a deployed plugin, update its catalog checksum and reload it
through your Vault deployment procedure. Build and deploy for compatible CPU
architecture and glibc versions; the development service uses Ubuntu 24.04.
For a build using a newer glibc, choose a compatible Debian/Ubuntu runtime
base, for example `VAULT_RUNTIME_BASE=debian:trixie make test-vault`.
This selects only the service image; compilation still uses your Linux host.
