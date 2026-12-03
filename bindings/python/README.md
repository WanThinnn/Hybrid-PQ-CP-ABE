# PQ-CP-ABE for Python

Python SDK for native Ciphertext-Policy Attribute-Based Encryption (CP-ABE) with post-quantum cryptography support. It combines AC17 (FAME), TKN20, or CoverCrypt with AES-GCM and optional ML-DSA digital signatures. CoverCrypt supports ML-KEM-768 for key encapsulation, while AC17 (FAME) and TKN20 use classical ABE.


```sh
python -m pip install pq-cp-abe
```

**Full documentation:** [Python SDK guide](https://wanthinnn.github.io/pq-cp-abe/bindings/python/) · [API reference](https://wanthinnn.github.io/pq-cp-abe/bindings/python/api/) · [CLI guide](https://wanthinnn.github.io/pq-cp-abe/bindings/python/cli/) · [Automatic API docs](https://wanthinnn.github.io/pq-cp-abe/bindings/python/api-generation/).

## AI coding assistant skill

Export the version-matched SDK usage skill into an application project:

```sh
python -m pq_cp_abe agent-kit export ./my-project
```

`python -m pq_cp_abe_agent_kit export ./my-project` exports without loading native
crypto. Both refuse an existing project skill; installation does not modify
agent settings automatically. See the [agent kit guide](https://wanthinnn.github.io/pq-cp-abe/sdk/agent-kit/).

## Object API

For a complete runnable workflow, follow [Encrypt files with CP-ABE in Python](https://wanthinnn.github.io/pq-cp-abe/bindings/python/encrypt-files/).
The [AC17 (FAME), TKN20 and CoverCrypt comparison](https://wanthinnn.github.io/pq-cp-abe/architecture/scheme-comparison/) explains backend and post-quantum mode selection.

`PqCpAbe` defaults to CoverCrypt. Pass `scheme` to select another backend.
This example encrypts a message for finance users and verifies an ML-DSA
signature on decryption.

```python
from pq_cp_abe import KemMode, MlDsaParameterSet, PqCpAbe

abe = PqCpAbe(
    config={"dimensions": [{"name": "department", "attributes": ["finance", "it"]}]},
    mode=KemMode.HYBRIDIZED,
)
parameter = MlDsaParameterSet.ML_DSA_65
# Agency/server signs its own report; this private key is not shared with users.
keys = abe.setup_with_signing(ml_dsa_parameter_set=parameter)
user_key = abe.keygen(keys.master_secret_key, "department::finance")

ciphertext = abe.encrypt_and_sign(
    keys.public_key, keys.signing_key, b"Quarterly report", "department::finance",
    aes_key_bits=192, ml_dsa_parameter_set=parameter,
)
plaintext = abe.decrypt_and_verify(user_key, keys.verification_key, ciphertext)
assert plaintext == b"Quarterly report"
```

Use `setup()`, `encrypt()`, and `decrypt()` for unsigned data. Encryption
accepts AES 128/192/256. Signed setup and encryption accept ML-DSA 44/65/87.
Omitting both parameters uses AES-256 and, when signing, ML-DSA-87.

| Class | Use |
| --- | --- |
| `AC17CPABE`, `TKN20CPABE` | Use a specific classical ABE scheme. |
| `CoverCryptABE` | Configure dimensions and `KemMode`. Use `add_dimension` or `add_attribute` to grow an authority and save both updated keys. |
| `AesGcm` | Generate a key and a fresh nonce, then encrypt or decrypt bytes. |
| `MlDsa`, `MlKem` | Sign and verify with raw keys, or encapsulate and decapsulate a shared secret. `get_sizes()` reports sizes for the selected parameter set. |

CoverCrypt supports `KemMode.HYBRIDIZED`, `POST_QUANTUM`, and `CLASSIC`. Its
post-quantum component uses ML-KEM-768. Standalone `MlKem` supports 512/768/1024.
When adding an attribute, the native runtime reads the mode from
`HCPABE_COVERCRYPT_MODE`.

## Functional API

Use package-level functions when passing the scheme per operation or working
with files. Native failures raise `AbeError` and its subclasses.

See the [functional API reference](https://wanthinnn.github.io/pq-cp-abe/bindings/python/api/#functional-operations) for the retained package-level functions.

File operations include `setup_files`, `generate_secret_key_file`,
`encrypt_file`, and `decrypt_file`. For signed setup, use
`setup_files_with_signing(..., legacy_key_names=False)` to generate the
`ml-dsa_sk.key` and `ml-dsa_pk.key` filenames. `call_*` remains available
for existing integrations.

## Post-quantum ABE from the CLI

Use `python -m pq_cp_abe` to select the Python CLI if multiple installations
provide `pq-cp-abe`. The `--setup` command accepts `--config` or the
`HCPABE_COVERCRYPT_CONFIG` environment variable.

```sh
pq-cp-abe --help
pq-cp-abe --encrypt --help
python -m pq_cp_abe --test
```

The full CLI workflow covers setup, user key generation, signed encryption,
and verification. [CoverCrypt CLI example](https://wanthinnn.github.io/pq-cp-abe/native/cli/#covercrypt-with-ml-dsa-signatures)

Platform wheels bundle the native library. For staging, building, and
verifying wheels, see the [Python wheel workflow](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE/blob/main/.github/workflows/publish-pypi.yml).

## Object workflow and key ownership

Main Python/JavaScript examples use `PqCpAbe` for ABE configuration and combined
document encryption, `SignatureKey` for independent signing, and `UserProfile`
for persisted user credentials. The authority pair from `setup_with_signing` /
`setupWithSigning` belongs to the server; each user gets a distinct pair through
`keygen_with_signing` / `keygenWithSigning`, or creates it locally in a profile.
Signing keys are independent of attributes; enrollment binds identity/rights.
Old functional APIs remain available in the API reference.
