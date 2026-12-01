# Generated third-party notices

Run from a shell with Python 3, Cargo/Rust and Go available:

```sh
bash scripts/gen-third-party-licenses.sh
# Equivalent:
bash scripts/gen-third-party-licenses.sh --all
```

The generator writes `THIRD_PARTY_LICENSES.txt` to these source directories:

- repository root;
- `bindings/python`, `bindings/wasm`, `bindings/npm`;
- `bindings/ffi` and its `rabe`, `covercrypt`, `pqc-underskrift`, `circl` bridges;
- `plugins/vault`.

All destinations receive the same consolidated dependency inventory, including
Vault. This is a source-wide superset, not a claim that each binding links every
listed dependency. Rust text validation and version-bound overrides are
documented in [rust/README.md](rust/README.md).

To generate only one file, without updating source copies:

```sh
bash scripts/gen-third-party-licenses.sh build/notices/core.txt
bash scripts/gen-third-party-licenses.sh build/notices/vault.txt --include-vault
```

An explicit path defaults to core Rust/vendor and CIRCL native/WASM dependencies;
`--include-vault` additionally resolves the Linux Vault executable's dependency
graph. Go runtime license/patent notices are included. Metadata resolution may
download dependencies but does not compile the SDK. Missing required text or
failed metadata resolution returns nonzero and preserves previous inventories.
Successful writes replace each destination atomically.

Release packages additionally carry their individual license directory trees.
WASM/npm packaging requires notices from the actual Emscripten toolchain;
the consolidated source inventory does not replace those checks.
