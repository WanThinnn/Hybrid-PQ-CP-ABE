---
icon: lucide/code-xml
---

# Native C and C++ API

Use the native API when your application links the SDK directly. C and C++
call the same public C ABI. Include `hybrid_pq_cp_abe/hybrid-pq-cp-abe.h` and
link a library built for your platform. [Native build guide](build.md)

## Download a prebuilt native SDK

For most users, downloading a prebuilt SDK is faster than building the native library from source.

Choose the package for your platform. These links point directly to the archive, so the download starts without opening the GitHub Releases page.

<div class="pq-download-grid" markdown>

[:lucide-download: **Windows x86-64**](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE/releases/latest){ .md-button .pq-download-button data-platform="windows" data-arch="x86_64" }

[:lucide-download: **Linux x86-64**](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE/releases/latest){ .md-button .pq-download-button data-platform="linux" data-arch="x86_64" }

[:lucide-download: **macOS 12+ · Apple Silicon**](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE/releases/latest){ .md-button .pq-download-button data-platform="macos" data-arch="arm64" }

[:lucide-download: **macOS 12+ · Intel**](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE/releases/latest){ .md-button .pq-download-button data-platform="macos" data-arch="x86_64" }

</div>

Extract the archive and use its `include/` directory for headers and `lib/` directory for linking. Keep the headers and native libraries from the **same release**.

!!! note
    The download buttons resolve the latest stable GitHub Release at page load and link to its real versioned archive, for example `libhybrid-pq-cp-abe_linux_x86_64_v6.1.0.zip`. If JavaScript is unavailable, the buttons fall back to the latest Release page. The macOS builds target macOS 12.0 or later.

If a suitable prebuilt archive is not available for your OS or architecture, follow the [build-from-source guide](build.md).

## Encrypt and decrypt a file

This example uses the current native API to create an AC17 (FAME) authority, issue a key for
`admin`, and encrypt a file under that policy. Run it in a fresh working
directory. Setup writes `authority_pk.key` and `authority_msk.key`.

Save as `demo.cpp`.

```cpp
#include <stdio.h>
#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"

static int succeeded(int status, const char *operation)
{
    if (status == HCPABE_SUCCESS)
        return 1;
    fprintf(stderr, "%s failed (%d): %s\n", operation, status, getErrorMessage(status));
    return 0;
}

int main(void)
{
    const CPABEScheme scheme = CPABE_SCHEME_AC17;
    if (!succeeded(setup_with_scheme("authority", scheme), "setup") ||
        !succeeded(generateSecretKey_with_scheme("authority_msk.key", "admin",
                                                 "user.key", scheme), "keygen") ||
        !succeeded(hybrid_cpabe_encrypt_with_scheme("authority_pk.key", "message.txt",
                                                    "admin", "message.enc", scheme), "encrypt") ||
        !succeeded(hybrid_cpabe_decrypt("user.key", "message.enc", "recovered.txt"), "decrypt"))
        return 1;

    return 0;
}
```

### Compile and run on Windows

Use a normal **PowerShell** window. The SDK is already built; you do not need
to rebuild the library or install its source-build dependencies.

#### 1. Select your extracted SDK

Set `$SDK` to the folder containing `bin`, `include` and `lib`. Change the path
and version below to match your download:

```powershell
$SDK = "$env:USERPROFILE\Downloads\libhybrid-pq-cp-abe_win_x86_64_vX.Y.Z\libhybrid-pq-cp-abe_win_x86_64_vX.Y.Z"
& "$SDK\bin\pq-cp-abe.exe" --help
```

If you see the command help, the SDK's ready-made CLI works. You can use it
immediately by following the [CLI examples](cli.md). No compiler is needed
for this option.

#### 2. Compile demo.cpp if you want to use the native API

To turn the C++ example into an executable, you need a C++ compiler. This
example uses **MinGW-w64 G++**. Check that it is available in PowerShell:

```powershell
g++ --version
```

If `g++` is not found, follow the [Windows C++ compiler setup](build.md#windows-c-compiler-setup),
then return here. If you only want to use the bundled CLI, skip this step.

Create a fresh example folder and save the C++ code above as `demo.cpp` inside it:

```powershell
New-Item -ItemType Directory -Path "$env:USERPROFILE\Downloads\pq-cp-abe-demo"
Set-Location "$env:USERPROFILE\Downloads\pq-cp-abe-demo"
```

Compile the example and copy the two runtime files next to it:

```powershell
g++ -std=c++17 -DUSE_DLL "-I$SDK/include" demo.cpp "$SDK/lib/libhybrid-pq-cp-abe_dll.lib" -o demo.exe
if ($LASTEXITCODE -ne 0) { throw "Compilation failed" }
Copy-Item "$SDK\lib\libhybrid-pq-cp-abe.dll" .
Copy-Item "$SDK\lib\libcircl_ffi.dll" .
```

#### 3. Run the example

In the same example folder, create an input file, run the program and compare
the recovered file:

```powershell
Set-Content -Path message.txt -Value "hello from the native SDK" -Encoding ascii
.\demo.exe
if ($LASTEXITCODE -ne 0) { throw "The demo failed" }
fc.exe /b message.txt recovered.txt
```

If the comparison reports no differences, encryption and decryption succeeded.
Keep the two DLLs beside `demo.exe`. Once built, the program also runs from
ordinary CMD (`demo.exe`) or Git Bash (`./demo.exe`).


### Compile and run on Linux / macOS

Use G++ on Linux or Apple Clang++ from the Xcode Command Line Tools on macOS.
`SDK` is a shell variable holding the **full path to the extracted SDK folder**,
which contains both `include/` and `lib/`. Replace `vX.Y.Z` with your downloaded
version. Keep these commands in one terminal session.

Create a fresh working folder, then save the C++ example above as `demo.cpp` there:

```sh
mkdir -p "$HOME/Downloads/pq-cp-abe-demo"
cd "$HOME/Downloads/pq-cp-abe-demo"
```

#### Linux

Select the extracted Linux x86-64 package and compile against its `.so`:

```sh
SDK="$HOME/Downloads/libhybrid-pq-cp-abe_linux_x86_64_vX.Y.Z"
g++ -std=c++17 -Wall -Wextra -I"$SDK/include" demo.cpp -L"$SDK/lib" -lhybrid-pq-cp-abe -o demo
printf '%s\n' 'hello from the native SDK' > message.txt
LD_LIBRARY_PATH="$SDK/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" ./demo
cmp message.txt recovered.txt
```

`LD_LIBRARY_PATH` makes the SDK's `libhybrid-pq-cp-abe.so` available to the loader
for this run without changing your shell configuration.

#### macOS

Choose the package matching your machine: **arm64** for Apple Silicon or
**x86_64** for Intel. The prebuilt SDK requires macOS 12 or newer. If the compiler
is missing, install the Xcode Command Line Tools with `xcode-select --install`.

```sh
SDK="$HOME/Downloads/libhybrid-pq-cp-abe_macos_arm64_vX.Y.Z"
# On Intel, use the extracted macos_x86_64 folder instead.
clang++ -std=c++17 -Wall -Wextra -I"$SDK/include" demo.cpp -L"$SDK/lib" -lhybrid-pq-cp-abe -Wl,-rpath,"$SDK/lib" -o demo
printf '%s\n' 'hello from the native SDK' > message.txt
./demo
cmp message.txt recovered.txt
```

The macOS SDK provides `libhybrid-pq-cp-abe.dylib`. The linker embeds `$SDK/lib`
as a runtime search path to resolve the library's `@rpath` install name. If you
move the SDK directory, rebuild the example with its new path. Use a compiler
target matching the downloaded archive, including when running under Rosetta.

#### Check the result

Both Unix examples create the keys, `message.txt`, `message.enc` and
`recovered.txt` in the working folder. If `cmp` prints nothing and exits
successfully, the recovered file matches the original byte for byte.

If you built from repository source with `make shared`, set `SDK` to that
checkout instead, for example `SDK="$HOME/projects/Hybrid-PQ-CP-ABE"`. It must
contain the platform's built shared library under `lib/`. Only `message.enc`
is encrypted; the input and recovered text files contain plaintext.


## Choose the operations you need

| Task | C entry points |
| --- | --- |
| Create an authority and issue a file-based key | `setup_with_scheme`, `generateSecretKey_with_scheme` |
| Create an authority or issue a key in memory | `hybrid_cpabe_setupBuffer_with_scheme`, `hybrid_cpabe_genkeyBuffer_with_scheme` |
| Encrypt with an explicit AES key size | `hybrid_cpabe_encrypt_with_params`, `hybrid_cpabe_encryptBuffer_with_params` |
| Create signing keys and sign or verify files | `hybrid_cpabe_setup_with_signing_keys`, `hybrid_cpabe_encrypt_and_sign_with_params`, `hybrid_cpabe_decrypt_and_verify` |
| Configure CoverCrypt in memory | `hybrid_cpabe_covercrypt_setupBuffer_from_json` |
| Release native output buffers | `freeBuffer` |

For CoverCrypt file setup, set `HCPABE_COVERCRYPT_CONFIG` to the dimensions
JSON path and choose `CPABE_SCHEME_COVERCRYPT`. Decryption detects the
ciphertext's scheme and parameters. Supply a trusted verification key to
the verify API when signature verification is required. [CoverCrypt configuration](cli.md#covercrypt-with-ml-dsa-signatures)

The `_with_params` encryptors emit V3. Use the compatible existing encrypt
functions when an older runtime must read the ciphertext. Release each
library-owned output buffer with `freeBuffer` from the same library.
[Parameter and buffer contracts](parameters.md) · [Public C header](../../include/hybrid_pq_cp_abe/hybrid-pq-cp-abe.h)

## v6.2 signatures, profiles and documents

Use `crypto-params.h` for enums/constants. The ABE umbrella retains the primary
`hybrid_cpabe_*` entry points, including document encryption, decryption,
countersigning, ciphertext envelopes and migration. Dedicated headers organize
primitives, key handles, document adapters, PDF/PKI and user profiles. All public
headers can be included by C or C++ callers.

`digital_signature_*` accepts all seven selectors; `composite_signature_*`
accepts only four composite algorithms. Key handles are owned opaque values;
free them once with the matching key-free function, not `freeBuffer`. Initialize
byte outputs to NULL/0, keep them distinct and free them through `freeBuffer`.
Never free a handle while another operation uses it.

In **6.2.1-beta source builds**, `digital_signature_export_key` defaults to
unencrypted DER PKCS#8 and `import_key` also accepts legacy `HCPASK01` keys.
Public SDK 6.2.0 retains its original SDK-format persistence. Raw setup ML-DSA keys need their Base64 layer
decoded before `digital_signature_import_ml_dsa`. User profiles preserve
separate ABE and signing secrets without generating an extra wrapping key.

The source-only beta adds `digital_signature_export_pkcs8`, `digital_signature_import_pkcs8`,
`digital_signature_export_pkcs12`, `digital_signature_import_pkcs12`,
`digital_signature_export_pkcs12_with_mac_iterations`,
`signature_certificate_check_crl` and `signature_certificate_verify_chain_with_crls`.
See [key exchange and offline CRLs](../post-quantum-digital-signature/offline-pki.md)
for ABI ownership, supported profiles and CRL status semantics.

`hybrid_cpabe_encryptBuffer_and_sign_document_with_params` embeds the document
signature and creates the signed package before ABE encryption. Its decrypt
counterpart returns the signed document after verifying package and CMS.
Legacy `hybrid_cpabe_encryptBuffer_and_sign_with_params` remains a signed-payload
operation. PDF uses `HCPABE_DOCUMENT_PDF`; other formats fail closed.

Trusted countersign requires an authorized ABE key. Opaque ciphertext signing
does not decrypt and needs application replay admission. See
[PDF workflows](../post-quantum-digital-signature/README.md),
[replay protection](../post-quantum-digital-signature/replay-protection.md) and
[errors](../sdk/reference/errors.md).

## Complete public C declaration inventory

Grouped by the owning header, including retained compatibility exports. These
are actual `LIB_API` declarations from this checkout; include the headers to
obtain their types and platform export/calling conventions. Internal C++ scheme
helpers and Rust/Go bridge ABIs are not public SDK substitutes.

### api.h

```c
const char *getVersion(void);
const char *getErrorMessage(int errorCode);
void freeBuffer(unsigned char *buffer);
```

### hybrid-pq-cp-abe.h

```c
int setup(const char *path);
int setup_with_scheme(const char *path, CPABEScheme scheme);
int hybrid_cpabe_setup_with_pqc(const char *path);
int hybrid_cpabe_setup_with_pqc_scheme(const char *path, CPABEScheme scheme);
int generateSecretKey(const char *masterKeyFile, const char *attributes, const char *privateKeyFile);
int generateSecretKey_with_scheme(const char *masterKeyFile, const char *attributes, const char *privateKeyFile, CPABEScheme scheme);
int hybrid_cpabe_encrypt(const char *publicKeyFile, const char *plaintextFile, const char *policy, const char *ciphertextFile);
int hybrid_cpabe_encrypt_with_scheme(const char *publicKeyFile, const char *plaintextFile, const char *policy, const char *ciphertextFile, CPABEScheme scheme);
int hybrid_cpabe_decrypt(const char *privateKeyFile, const char *ciphertextFile, const char *recovertextFile);
int hybrid_cpabe_encrypt_and_sign(const char *publicKeyFile, const char *pqcPrivateKeyFile, const char *plaintextFile, const char *policy, const char *ciphertextFile);
int hybrid_cpabe_decrypt_and_verify(const char *privateKeyFile, const char *pqcPublicKeyFile, const char *ciphertextFile, const char *recovertextFile);
int hybrid_cpabe_setupBuffer_with_scheme( unsigned char **pkBuffer, size_t *pkLen, unsigned char **mskBuffer, size_t *mskLen, CPABEScheme scheme);
int hybrid_cpabe_setupBuffer_with_pqc_scheme( unsigned char **abePkBuffer, size_t *abePkLen, unsigned char **abeMskBuffer, size_t *abeMskLen, unsigned char **pqcPkBuffer, size_t *pqcPkLen, unsigned char **pqcMskBuffer, size_t *pqcMskLen, CPABEScheme scheme);
int hybrid_cpabe_genkeyBuffer_with_scheme( const unsigned char *mskBuffer, size_t mskLen, const char *attributes, unsigned char **skBuffer, size_t *skLen, CPABEScheme scheme);
int hybrid_cpabe_encryptBuffer( const unsigned char *publicKey, size_t pkLen, const unsigned char *plaintext, size_t ptLen, const char *policy, unsigned char **ciphertext, size_t *ctLen);
int hybrid_cpabe_encryptBuffer_with_scheme( const unsigned char *publicKey, size_t pkLen, const unsigned char *plaintext, size_t ptLen, const char *policy, unsigned char **ciphertext, size_t *ctLen, CPABEScheme scheme);
int hybrid_cpabe_encrypt_and_sign_with_scheme( const char *publicKeyFile, const char *pqcPrivateKeyFile, const char *plaintextFile, const char *policy, const char *ciphertextFile, CPABEScheme scheme);
int hybrid_cpabe_encryptBuffer_and_sign_with_scheme( const unsigned char *publicKey, size_t pkLen, const unsigned char *pqcPrivKey, size_t pqcPrivLen, const unsigned char *plaintext, size_t ptLen, const char *policy, unsigned char **ciphertext, size_t *ctLen, CPABEScheme scheme);
int hybrid_cpabe_encryptBuffer_and_sign( const unsigned char *publicKey, size_t pkLen, const unsigned char *pqcPrivKey, size_t pqcPrivLen, const unsigned char *plaintext, size_t ptLen, const char *policy, unsigned char **ciphertext, size_t *ctLen);
int hybrid_cpabe_decryptBuffer( const unsigned char *privateKey, size_t skLen, const unsigned char *ciphertext, size_t ctLen, unsigned char **plaintext, size_t *ptLen);
int hybrid_cpabe_decryptBuffer_and_verify( const unsigned char *privateKey, size_t skLen, const unsigned char *pqcPubKey, size_t pqcPubLen, const unsigned char *ciphertext, size_t ctLen, unsigned char **plaintext, size_t *ptLen);
int hybrid_cpabe_encryptBuffer_with_params( const unsigned char *pk, size_t pk_len, const unsigned char *plaintext, size_t pt_len, const char *policy, unsigned char **ct, size_t *ct_len, CPABEScheme scheme, int aes_key_bits);
int hybrid_cpabe_encryptBuffer_and_sign_with_params( const unsigned char *pk, size_t pk_len, const unsigned char *signing_key, size_t signing_key_len, const unsigned char *plaintext, size_t pt_len, const char *policy, unsigned char **ct, size_t *ct_len, CPABEScheme scheme, int aes_key_bits, int ml_dsa_parameter_set);
int hybrid_cpabe_encrypt_with_params( const char *pk_path, const char *plaintext_path, const char *policy, const char *ct_path, CPABEScheme scheme, int aes_key_bits);
int hybrid_cpabe_encrypt_and_sign_with_params( const char *pk_path, const char *signing_key_path, const char *plaintext_path, const char *policy, const char *ct_path, CPABEScheme scheme, int aes_key_bits, int ml_dsa_parameter_set);
int hybrid_cpabe_setupBuffer_with_ml_dsa( unsigned char **pk, size_t *pk_len, unsigned char **msk, size_t *msk_len, unsigned char **verification_key, size_t *verification_key_len, unsigned char **signing_key, size_t *signing_key_len, CPABEScheme scheme, int ml_dsa_parameter_set);
int hybrid_cpabe_setup_with_ml_dsa(const char *path, CPABEScheme scheme, int ml_dsa_parameter_set);
int hybrid_cpabe_setup_with_signing_keys(const char *path, CPABEScheme scheme, int ml_dsa_parameter_set);
int hybrid_cpabe_covercrypt_ml_kem_parameter_set(void);
int hybrid_cpabe_encryptBuffer_and_sign_document_with_params(HCPABEDocumentFormat format, const HCPABESignatureKey *user_key, const unsigned char *certificate, size_t certificate_len, const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count, const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int aes_bits, const unsigned char *document, size_t document_len, const char *policy, unsigned char **ciphertext, size_t *ciphertext_len);
int hybrid_cpabe_decryptBuffer_and_verify_document(HCPABEDocumentFormat format, const unsigned char *abe_user_key, size_t abe_user_key_len, const unsigned char *ciphertext, size_t ciphertext_len, const unsigned char *expected_certificate, size_t expected_certificate_len, size_t signature_index, uint64_t verification_time, int require_current_revision, unsigned char **document, size_t *document_len);
int hybrid_cpabe_countersignBuffer_document_with_params(HCPABEDocumentFormat format, const HCPABESignatureKey *server_key, const unsigned char *server_certificate, size_t server_certificate_len, const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count, const unsigned char *abe_user_key, size_t abe_user_key_len, const unsigned char *ciphertext, size_t ciphertext_len, const unsigned char *user_certificate, size_t user_certificate_len, uint64_t verification_time, const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int aes_bits, const char *policy, unsigned char **updated_ciphertext, size_t *updated_ciphertext_len);
int hybrid_cpabe_updateBuffer_signature_document_from_detached(HCPABEDocumentFormat format, const HCPABESignatureKey *new_key, const unsigned char *new_certificate, size_t new_certificate_len, const unsigned char *document, size_t document_len, int old_algorithm, const unsigned char *old_pk, size_t old_pk_len, const unsigned char *old_signature, size_t old_signature_len, const unsigned char *old_context, size_t old_context_len, unsigned char **signed_pdf, size_t *signed_pdf_len);
int hybrid_cpabe_updateBuffer_signature_document_from_ciphertext(HCPABEDocumentFormat format, const HCPABESignatureKey *new_key, const unsigned char *new_certificate, size_t new_certificate_len, const unsigned char *abe_user_key, size_t abe_user_key_len, const unsigned char *old_verify_key, size_t old_verify_key_len, const unsigned char *ciphertext, size_t ciphertext_len, unsigned char **signed_pdf, size_t *signed_pdf_len);
int hybrid_cpabe_encrypt_and_sign_document_with_params(const char *public_key_file, const HCPABESignatureKey *signing_key, const char *certificate_file, const char *document_file, const char *policy, const char *ciphertext_file, HCPABEDocumentFormat format, CPABEScheme scheme, int aes_bits);
int hybrid_cpabe_decrypt_and_verify_document(const char *private_key_file, const char *expected_certificate_file, const char *ciphertext_file, const char *document_file, HCPABEDocumentFormat format, size_t signature_index, uint64_t verification_time, int require_current_revision);
int hybrid_cpabe_update_signature_document_from_ciphertext(const HCPABESignatureKey *new_signing_key, const char *new_certificate_file, const char *abe_private_key_file, const char *old_verify_key_file, const char *ciphertext_file, const char *document_file, HCPABEDocumentFormat format);
int hybrid_cpabe_signBuffer_ciphertext(const HCPABESignatureKey *server_key, const unsigned char *ciphertext, size_t ciphertext_len, const unsigned char *metadata, size_t metadata_len, unsigned char **signed_envelope, size_t *signed_envelope_len);
int hybrid_cpabe_verifyBuffer_ciphertext(int server_algorithm, const unsigned char *server_pk, size_t server_pk_len, const unsigned char *envelope, size_t envelope_len, const unsigned char *expected_metadata, size_t expected_metadata_len, unsigned char **ciphertext, size_t *ciphertext_len);
int hybrid_cpabe_covercrypt_setupBuffer_from_json( const char *configJson, int mode, unsigned char **pkOut, size_t *pkLen, unsigned char **mskOut, size_t *mskOutLen);
int hybrid_cpabe_covercrypt_add_dimensionBuffer_with_mode( const unsigned char *msk, size_t mskLen, const char *dimensionJson, int mode, unsigned char **pkOut, size_t *pkLen, unsigned char **mskOut, size_t *mskOutLen);
int hybrid_cpabe_covercrypt_add_attributeBuffer( const unsigned char *msk, size_t mskLen, const char *dimension, const char *attribute, const char *afterOrNull, unsigned char **pkOut, size_t *pkLen, unsigned char **mskOut, size_t *mskOutLen);
int hybrid_cpabe_covercrypt_add_dimensionBuffer( const unsigned char *msk, size_t mskLen, const char *dimensionJson, unsigned char **pkOut, size_t *pkLen, unsigned char **mskOut, size_t *mskOutLen);
int hybrid_cpabe_covercrypt_add_attribute( const char *mskFile, const char *dimension, const char *attribute, const char *afterOrNull, const char *outPrefix);
int hybrid_cpabe_covercrypt_add_dimension( const char *mskFile, const char *dimensionJson, const char *outPrefix);
```

### aes-gcm.h

```c
int aes_gcm_generate_key(int key_size_bits, unsigned char **key, size_t *key_len);
int aes_gcm_encrypt( const unsigned char *key, size_t key_len, const unsigned char *iv, size_t iv_len, const unsigned char *plaintext, size_t pt_len, const unsigned char *aad, size_t aad_len, unsigned char **ciphertext, size_t *ct_len);
int aes_gcm_decrypt( const unsigned char *key, size_t key_len, const unsigned char *iv, size_t iv_len, const unsigned char *ciphertext, size_t ct_len, const unsigned char *aad, size_t aad_len, unsigned char **plaintext, size_t *pt_len);
```

### ml-dsa.h

```c
int ml_dsa_87_generate_keypair(unsigned char **pk, size_t *pk_len, unsigned char **sk, size_t *sk_len);
int ml_dsa_87_sign(const unsigned char *msg, size_t msg_len, const unsigned char *sk, unsigned char **sig, size_t *sig_len);
int ml_dsa_87_verify(const unsigned char *msg, size_t msg_len, const unsigned char *sig, size_t sig_len, const unsigned char *pk);
int ml_dsa_get_sizes(int parameter_set, size_t *pk_len, size_t *sk_len, size_t *sig_len);
int ml_dsa_generate_keypair(int parameter_set, unsigned char **pk, size_t *pk_len, unsigned char **sk, size_t *sk_len);
int ml_dsa_sign(int parameter_set, const unsigned char *msg, size_t msg_len, const unsigned char *sk, size_t sk_len, unsigned char **sig, size_t *sig_len);
int ml_dsa_verify(int parameter_set, const unsigned char *msg, size_t msg_len, const unsigned char *sig, size_t sig_len, const unsigned char *pk, size_t pk_len);
```

### ml-kem.h

```c
int ml_kem_get_sizes(int parameter_set, size_t *pk_len, size_t *sk_len, size_t *ct_len, size_t *ss_len);
int ml_kem_generate_keypair(int parameter_set, unsigned char **pk, size_t *pk_len, unsigned char **sk, size_t *sk_len);
int ml_kem_encapsulate(int parameter_set, const unsigned char *pk, size_t pk_len, unsigned char **ct, size_t *ct_len, unsigned char **ss, size_t *ss_len);
int ml_kem_decapsulate(int parameter_set, const unsigned char *sk, size_t sk_len, const unsigned char *ct, size_t ct_len, unsigned char **ss, size_t *ss_len);
```

### composite-signature.h

```c
int composite_signature_generate_keypair(int algorithm, unsigned char **pk, size_t *pk_len, HCPABECompositeKey **key);
void composite_signature_key_free(HCPABECompositeKey *key);
int composite_signature_sign(const HCPABECompositeKey *key, const unsigned char *message, size_t message_len, const unsigned char *context, size_t context_len, unsigned char **signature, size_t *signature_len);
int composite_signature_sign_prehashed(const HCPABECompositeKey *key, const unsigned char *prehash, size_t prehash_len, const unsigned char *context, size_t context_len, unsigned char **signature, size_t *signature_len);
int composite_signature_verify(int algorithm, const unsigned char *message, size_t message_len, const unsigned char *context, size_t context_len, const unsigned char *signature, size_t signature_len, const unsigned char *pk, size_t pk_len);
int composite_signature_verify_prehashed(int algorithm, const unsigned char *prehash, size_t prehash_len, const unsigned char *context, size_t context_len, const unsigned char *signature, size_t signature_len, const unsigned char *pk, size_t pk_len);
int digital_signature_generate_keypair(int algorithm, unsigned char **pk, size_t *pk_len, HCPABESignatureKey **key);
void digital_signature_key_free(HCPABESignatureKey *key);
int digital_signature_export_key(const HCPABESignatureKey *key, unsigned char **encoded, size_t *encoded_len);
int digital_signature_import_key(const unsigned char *encoded, size_t encoded_len, HCPABESignatureKey **key);
int digital_signature_key_public(const HCPABESignatureKey *key, int *algorithm, unsigned char **pk, size_t *pk_len);
int digital_signature_sign(const HCPABESignatureKey *key, const unsigned char *message, size_t message_len, const unsigned char *context, size_t context_len, unsigned char **signature, size_t *signature_len);
int digital_signature_verify(int algorithm, const unsigned char *message, size_t message_len, const unsigned char *context, size_t context_len, const unsigned char *signature, size_t signature_len, const unsigned char *pk, size_t pk_len);
```

### document-signature.h

```c
int user_profile_encryptBuffer_and_sign_document_with_params(HCPABEDocumentFormat format, const HCPABEUserProfile *profile, const unsigned char *certificate, size_t certificate_len, const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count, const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int aes_bits, const unsigned char *document, size_t document_len, const char *policy, unsigned char **ciphertext, size_t *ciphertext_len);
int user_profile_decryptBuffer_and_verify_document(HCPABEDocumentFormat format, const HCPABEUserProfile *profile, const unsigned char *ciphertext, size_t ciphertext_len, const unsigned char *expected_certificate, size_t expected_certificate_len, size_t signature_index, uint64_t verification_time, int require_current_revision, unsigned char **document, size_t *document_len);
int document_signature_sign(HCPABEDocumentFormat format, const HCPABESignatureKey *key, const unsigned char *certificate, size_t certificate_len, const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count, const unsigned char *document, size_t document_len, unsigned char **signed_document, size_t *signed_document_len);
int user_profile_sign_document(HCPABEDocumentFormat format,const HCPABEUserProfile *profile, const unsigned char *certificate,size_t certificate_len,const unsigned char *const *chain, const size_t *chain_lens,size_t chain_count,const unsigned char *document,size_t document_len, unsigned char **signed_document,size_t *signed_document_len);
int document_signature_verify(HCPABEDocumentFormat format, const unsigned char *document, size_t document_len, size_t index, const unsigned char *expected_certificate, size_t expected_certificate_len, uint64_t verification_time, int require_current_revision, int *algorithm);
int document_signature_certificate(HCPABEDocumentFormat format, const unsigned char *document, size_t document_len, size_t index, unsigned char **certificate, size_t *certificate_len);
```

### pdf-signature.h

```c
int signature_certificate_issue(const HCPABESignatureKey *issuer_key, int subject_algorithm, const unsigned char *subject_pk, size_t subject_pk_len, const char *subject_name, uint64_t not_before, uint64_t not_after, int is_ca, const unsigned char *issuer_certificate, size_t issuer_certificate_len, unsigned char **certificate, size_t *certificate_len);
int signature_csr_create(const HCPABESignatureKey *key, const char *subject_name, unsigned char **csr, size_t *csr_len);
int user_profile_csr(const HCPABEUserProfile *profile, const char *subject_name, unsigned char **csr, size_t *csr_len);
int signature_csr_verify(const unsigned char *csr,size_t csr_len,int algorithm, const unsigned char *expected_pk,size_t expected_pk_len);
int signature_certificate_verify_chain(const unsigned char *leaf, size_t leaf_len, const unsigned char *const *intermediates, const size_t *intermediate_lens, size_t count, const unsigned char *anchor, size_t anchor_len, uint64_t verification_time);
int pdf_signature_sign(const HCPABESignatureKey *key, const unsigned char *certificate, size_t certificate_len, const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count, const unsigned char *pdf, size_t pdf_len, unsigned char **signed_pdf, size_t *signed_pdf_len);
int pdf_signature_verify(const unsigned char *pdf, size_t pdf_len, size_t index, const unsigned char *expected_certificate, size_t expected_certificate_len, uint64_t verification_time, int require_current_revision, int *algorithm);
int pdf_signature_certificate(const unsigned char *pdf, size_t pdf_len, size_t index, unsigned char **certificate, size_t *certificate_len);
int user_profile_certificate(const HCPABEUserProfile *profile, const char *subject_name, uint64_t not_before, uint64_t not_after, int is_ca, unsigned char **certificate, size_t *certificate_len);
int user_profile_sign_pdf(const HCPABEUserProfile *profile, const unsigned char *certificate, size_t certificate_len, const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count, const unsigned char *pdf, size_t pdf_len, unsigned char **signed_pdf, size_t *signed_pdf_len);
int digital_signature_import_ml_dsa(int parameter, const unsigned char *pk, size_t pk_len, const unsigned char *sk, size_t sk_len, HCPABESignatureKey **key);
```

### user-profile.h

```c
int user_profile_create(const char *directory, const unsigned char *abe_user_key, size_t abe_user_key_len, int signature_algorithm);
int user_profile_load(const char *directory, HCPABEUserProfile **profile);
void user_profile_free(HCPABEUserProfile *profile);
int user_profile_public_key(const HCPABEUserProfile *profile, int *algorithm, unsigned char **public_key, size_t *public_key_len);
int user_profile_sign(const HCPABEUserProfile *profile, const unsigned char *message, size_t message_len, const unsigned char *context, size_t context_len, unsigned char **signature, size_t *signature_len);
int user_profile_decrypt(const HCPABEUserProfile *profile, const unsigned char *ciphertext, size_t ciphertext_len, unsigned char **plaintext, size_t *plaintext_len);
int user_profile_decrypt_and_verify(const HCPABEUserProfile *profile, const unsigned char *server_public_key, size_t server_public_key_len, const unsigned char *ciphertext, size_t ciphertext_len, unsigned char **plaintext, size_t *plaintext_len);
```
