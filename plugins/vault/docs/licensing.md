# Vault plugin licensing and corresponding source

This guide accompanies both stable and beta Vault plugin archives. The package
contains `vault-plugin-abe` and `libhybrid-pq-cp-abe.so`. These files combine
components with different licenses; the project's Apache-2.0 license does not
relicense third-party components.

## License map

| Component | Applicable terms | Included information |
| --- | --- | --- |
| Original Hybrid PQ-CP-ABE plugin and SDK code | Apache-2.0 | Root `LICENSE` and `NOTICE` |
| HashiCorp Vault Go API and SDK | MPL-2.0 | `licenses/go/github.com/hashicorp/vault/` and corresponding-source instructions below |
| CoverCrypt in the native library | BUSL-1.1, with the vendored Additional Use Grant | `vendor/cover_crypt/LICENSE.md` and root `NOTICE` |
| Other native, Rust and Go components, including the Go runtime | Their respective upstream licenses | `THIRD_PARTY_LICENSES.txt`, `vendor/`, `licenses/` and `licenses/dependencies.json` |

Retain the license texts, notices and corresponding-source information when
redistributing the package. Consult the included upstream texts for the
controlling terms; this guide does not grant additional rights.

## MPL-2.0 source availability

The plugin incorporates the following Vault modules. Their corresponding
upstream source is available without charge at these version-specific links:

| Go module | Version | Corresponding source ZIP | Upstream license |
| --- | --- | --- | --- |
| `github.com/hashicorp/vault/api` | `v1.23.0` | [API source](https://proxy.golang.org/github.com/hashicorp/vault/api/@v/v1.23.0.zip) | [MPL-2.0](https://github.com/hashicorp/vault/blob/api/v1.23.0/api/LICENSE) |
| `github.com/hashicorp/vault/sdk` | `v0.25.1` | [SDK source](https://proxy.golang.org/github.com/hashicorp/vault/sdk/@v/v0.25.1.zip) | [MPL-2.0](https://github.com/hashicorp/vault/blob/sdk/v0.25.1/sdk/LICENSE) |

These source ZIPs contain the module sources, not just license texts. You may
also obtain them using Go, without building or running the plugin:

```sh
go mod download -json github.com/hashicorp/vault/api@v1.23.0
go mod download -json github.com/hashicorp/vault/sdk@v0.25.1
```

The commands report `Zip` and `Dir`, the local source archive and extracted
source directory. The package includes the plugin's `go.mod` at
`licenses/vault/go.mod`; `licenses/dependencies.json` records the resolved
dependency versions. For other Go modules in that inventory, use
`go mod download -json MODULE@VERSION` to obtain their corresponding sources.

The plugin's Go manifest selects upstream Vault API/SDK modules without local
replacement directives. Original plugin sources and native-library sources are
available in the [Hybrid-PQ-CP-ABE repository](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE).
For a stable release, use the `v<VERSION>` tag matching the package's `VERSION`.
For a beta artifact, use the source commit shown on the Actions run from which
the artifact was downloaded. Preserve that commit reference if redistributing
a beta build.

The MPL-covered sources remain available under MPL-2.0. Its section 3.2
requires executable recipients to be informed how to obtain corresponding
source. If you modify MPL-covered files and redistribute binaries incorporating
them, make those modified sources available under MPL-2.0 and update this source
information to identify your actual version. Upstream source links alone do
not describe downstream modifications.

## CoverCrypt production use

The accompanying native library includes CoverCrypt under the license text at
`vendor/cover_crypt/LICENSE.md`. Its Additional Use Grant limits production use
to a total of 4 vCPUs on virtual machines or 2 physical cores on bare-metal
machines, and excludes offering the Licensed Work to third parties. The text
also specifies change-date/change-license provisions and commercial licensing
arrangements. Review that exact text for your deployment; an Apache-2.0 plugin
license does not remove these conditions from its dependencies.

Calling a build "beta" or distributing it as an Actions artifact does not remove
license obligations. Including notices does not itself grant production or
hosted-service rights beyond those granted by the applicable licenses.

## Vault server and test containers

The plugin ZIP does not contain the Vault server executable or a container
image. The repository's Dockerfile downloads Vault separately to run integration
tests. The Vault server and container components retain their own licensing
terms; the MPL-2.0 terms of the Go API/SDK are not a license grant for every
Vault server version. Review those terms separately if distributing a server
binary, a container image, or a hosted service.
