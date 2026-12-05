---
icon: lucide/key-round
---

# HashiCorp Vault

The Linux ABE secrets engine runs the native library inside Vault. Each
mount stores one authority and keeps its master secret in Vault storage.
Applications can issue user keys and encrypt data through the mount.
[Plugin source and build instructions](../../plugins/vault/README.md)

## Licensing

The plugin package includes components under Apache-2.0, MPL-2.0 and other
upstream licenses. The accompanying native library includes CoverCrypt under
BUSL-1.1 with production-use conditions. Read the
[license map and corresponding-source guide](../../plugins/vault/docs/licensing.md)
before deployment or redistribution. The same guide is included as
`docs/licensing.md` in stable and beta Vault ZIPs, with exact-version Vault
API/SDK source download links and a copy of the plugin's Go manifest.

## Install and mount

Use the Linux Vault plugin release archive or build it with `make vault`.
Source builds use Go PIE with external linking and request full RELRO/NOW and
a non-executable stack. CGO compilation enables strong stack protection and
PIE. The Vault workflow and extracted-package verifier inspect the resulting
ELF executable and shared library; packaging fails when required mitigations
are missing. These gates require a fresh successful build for release acceptance.

Place `vault-plugin-abe` and `libhybrid-pq-cp-abe.so` together in the directory
configured as Vault's `plugin_directory`. Register the executable with its
SHA-256 checksum and enable a mount named `abe`.

```sh
PLUGIN_DIR=/absolute/path/to/plugin-directory
sha256=$(sha256sum "$PLUGIN_DIR/vault-plugin-abe" | cut -d ' ' -f 1)
vault plugin register -sha256="$sha256" -command=vault-plugin-abe secret vault-plugin-abe
vault secrets enable -path=abe vault-plugin-abe
```

## Provision a CoverCrypt authority

From the library repo, use the example dimensions file below. Vault CLI reads
`@file` on the client and sends the JSON in the request. Run this on a fresh
mount. `create_only=true` protects an existing authority from replacement.

```sh
public_key=$(vault write -field=public_key abe/setup scheme=covercrypt \
  config_json=@scripts/covercrypt-demo.json mode=hybridized pqc=false create_only=true)
user_key=$(vault write -field=secret_key abe/genkey scheme=covercrypt \
  attributes='Department::IT Level::ADMIN')
ciphertext=$(vault write -field=ciphertext abe/encrypt scheme=covercrypt \
  public_key="$public_key" plaintext=aGVsbG8= policy='Department::IT && Level::ADMIN')
vault write -field=plaintext abe/decrypt secret_key="$user_key" \
  ciphertext="$ciphertext" | base64 --decode
```

The example recovers `hello`. Treat user keys returned by `genkey` as secrets.
Setup can enable ML-DSA with `pqc=true`. Supply the trusted `pqc_public_key`
to require verification on decryption. [Signed workflow](../../plugins/vault/README.md#covercrypt-configuration-and-api)

Use `abe/add_dimension` to grow a CoverCrypt authority and save the returned
public key. Issue new user keys to grant rights in the new dimension.
[Authority lifecycle, references, and recovery](../../plugins/vault/docs/authority.md) · [Integration tests](../../plugins/vault/docs/testing.md)


## SDK guides

- [Signatures and ciphertext envelopes](../../plugins/vault/docs/signatures.md)
- [Embedded document signatures and migration](../../plugins/vault/docs/documents.md)
- [CSR and certificates](../../plugins/vault/docs/certificates.md)
- [User key provisioning](../../plugins/vault/docs/user-keys.md)
- [Plugin architecture](../../plugins/vault/docs/architecture.md)
