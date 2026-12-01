---
title: Command line
icon: lucide/terminal
---

# Command line

The native executable, Python CLI and Node CLI expose the same command
vocabulary. Use the launcher matching your installation:

| Interface | Launcher / setup guide |
| --- | --- |
| Native | `pq-cp-abe` / [native CLI](../../native/cli.md) |
| Python | [Python CLI installation and invocation](../../bindings/python/cli.md) |
| Node/npm | [Node CLI installation and invocation](../../bindings/wasm/cli.md) |

Run `pq-cp-abe help COMMAND` or `pq-cp-abe COMMAND --help` for arguments. A
command named `document_*` embeds/verifies a document signature; ordinary
`encrypt --sign` / `decrypt --verify` preserve signed-payload behavior.

## Keys and data

| Commands | Purpose |
| --- | --- |
| `setup`, `genkey` | Create authority, issue attribute key |
| `encrypt`, `decrypt` | Host file encryption/decryption; optional legacy signature verification |
| `setup_buffer`, `genkey_buffer` | Key buffer operations with Base64 output |
| `encrypt_buffer`, `decrypt_buffer` | Text/buffer workflows; output can be stdout |
| `add_dimension`, `add_attribute` | CoverCrypt authority growth |
| `version`, `help` | Runtime version and usage |

Use `--scheme ac17|tkn20|covercrypt`, `--aes-bits 128|192|256`, and
`--ml-dsa 44|65|87` where supported. Setup's `--with-signing-keys` creates the
authority signing pair. CoverCrypt CLI setup requires dimensions configuration;
see the launcher-specific guides. The CLI's default scheme is AC17 (FAME); examples
specify it explicitly.

## Signature and document commands

The complete positional command synopsis below comes from the native command
help table. Python and Node tests cover the shared vocabulary. Match the
installed runtime version when using new 6.2 commands.

### signature_keygen

```text
pq-cp-abe signature_keygen <algorithm> <private-key> <public-key>
```

Generate a seven-algorithm signing key. 6.2.1-beta source builds default to DER
PKCS#8; public SDK 6.2.0 uses its original SDK key format.

### signature_csr

```text
pq-cp-abe signature_csr <private-key> <subject> <csr>
```

Create a DER PKCS#10 CSR from an SDK signing key.

### signature_cert

```text
pq-cp-abe signature_cert [--valid-days DAYS] <private-key> <subject> <certificate>
```

Create a self-signed DER X.509 certificate for the signing key.

### document_sign

```text
pq-cp-abe document_sign [--format pdf] <private-key> <certificate> <input> <output>
```

Embed a document signature; PDF is currently the supported adapter.

### document_verify

```text
pq-cp-abe document_verify [--format pdf] [--index N] [--at UNIX] [--allow-old-revision] <certificate> <input>
```

Verify an embedded document signature against a pinned leaf certificate.

### document_encrypt

```text
pq-cp-abe document_encrypt [--format pdf] [--scheme NAME] [--aes-bits BITS] <public-key> <private-key> <certificate> <input> <policy> <ciphertext>
```

Sign the document, embed the signature, then encrypt it with CP-ABE.

### document_decrypt

```text
pq-cp-abe document_decrypt [--format pdf] [--index N] [--at UNIX] [--allow-old-revision] <user-key> <certificate> <ciphertext> <output>
```

Decrypt CP-ABE ciphertext and verify the embedded document signature.

### ciphertext_sign

```text
pq-cp-abe ciphertext_sign [--metadata TEXT] <private-key> <ciphertext> <envelope>
```

Sign opaque ciphertext plus request metadata for an untrusted server workflow.

### ciphertext_verify

```text
pq-cp-abe ciphertext_verify [--metadata TEXT] <algorithm> <public-key> <envelope> <ciphertext>
```

Verify a ciphertext envelope before decryption and recover the ciphertext.

### document_countersign

```text
pq-cp-abe document_countersign [--format pdf] [--scheme NAME] [--aes-bits BITS] [--at UNIX] <private-key> <server-certificate> <user-certificate> <user-key> <ciphertext> <public-key> <policy> <output>
```

Trusted-server flow: decrypt, verify user signature, append server signature, and re-encrypt.

### document_migrate

```text
pq-cp-abe document_migrate [--format pdf] <private-key> <certificate> <user-key> <verification-key> <ciphertext> <output>
```

Verify a legacy signed ciphertext and emit a newly embedded signed document.

## Interpretation

Algorithm names are `mldsa44`, `mldsa65`, `mldsa87`, `mldsa44-ed25519`,
`mldsa65-ed25519`, `mldsa87-ed448`, `mldsa87-ecdsa-p384`.
Certificate/CSR files are DER. Signing keys default to unencrypted DER PKCS#8
in **6.2.1-beta source builds**; public 6.2.0 uses SDK `HCPASK01`.
`signature_cert` produces a self-signed convenience certificate;
use external CA enrollment for a trusted identity.

6.2.1-beta also adds `signature_export_pkcs8`, `signature_import_pkcs8`,
`signature_export_pkcs12`, `signature_import_pkcs12`, `certificate_check_crl`
and `certificate_verify_chain_crls` to native/Python/Node CLIs. These are absent
from public 6.2.0. See [commands, passwords and exit codes](../../post-quantum-digital-signature/offline-pki.md).

`--index` selects a signature; `--allow-old-revision` relaxes final-revision
coverage only. `--at` takes Unix seconds. `--metadata` must match exactly during
envelope verification, but is not a persistent replay guard.

`document_countersign` requires a trusted server with an authorized ABE user
key. `document_migrate` verifies the old signed ciphertext and creates a new
embedded signature; its output is a document, not a new ciphertext.
