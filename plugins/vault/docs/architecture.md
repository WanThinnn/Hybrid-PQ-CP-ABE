# Vault plugin architecture

`vault-plugin-abe/plugin/factory.go` preserves the existing import and Factory.
`plugin/authority/` owns HTTP schemas, authorization boundaries, authority storage
and authority regression tests. `plugin/signatures/` owns signature, document and certificate HTTP schemas; it borrows authority secrets through a locked callback only for operations that need them. `plugin/signatures/native/` owns the new native signature,
document, certificate and user provisioning bridge. No handle is serialized.
The existing `go test ./...` build helper discovers all packages.

`make vault` consumes the existing native shared library without invoking the
native/dependency build. A content-based record covers SDK headers/library,
plugin sources/module files and Go configuration. Unchanged inputs and intact
plugin/runtime artifacts skip Go build and retain timestamps. `make test-vault`
only validates that record before running tests; it never repairs artifacts or
builds the SDK/plugin automatically. Test-source and generated notice changes
do not invalidate the plugin executable.


Source implementation only: the new plugin/native pair has not been built or
runtime-tested in this change. Deploy matching binaries together. Old plugins,
despite linking the new SDK, do not gain these HTTP operations automatically.

[Authority](authority.md) · [Signatures](signatures.md) · [Documents](documents.md) · [Certificates](certificates.md) · [User keys](user-keys.md) · [Testing](testing.md)
