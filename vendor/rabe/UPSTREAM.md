# Vendored RABE backend

Source: https://github.com/WanThinnn/rabe.git

Pinned commit: cc38780560125f344d74c92cc973d829d60dfd8f

Upstream authors and MIT terms are retained in LICENSE and source files.
SDK integration patch: optional per-scheme Cargo features; the SDK bridge
enables only serde and ac17-cp. Default builds retain all schemes.
The SDK-owned C ABI lives in bindings/ffi/rabe, outside this vendor.
