// SPDX-License-Identifier: Apache-2.0
#ifndef HYBRID_PQ_CP_ABE_H
#define HYBRID_PQ_CP_ABE_H

#ifdef __cplusplus
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#else
#include <stddef.h>
#include <stdint.h>
#endif

// Common definitions
#include "version.h"
#include "api.h"
#include "crypto-params.h"
#include "cpabe-scheme.h"

// Cryptographic primitives
#include "aes-gcm.h"
#include "ml-kem.h"
#include "ml-dsa.h"
#include "composite-signature.h"

// Profiles and document signatures
#include "user-profile.h"
#include "pdf-signature.h"
#include "document-signature.h"

// ============================================================================
// Constants
// ============================================================================
#ifdef __cplusplus
namespace HybridCPABE
{
    constexpr uint8_t FORMAT_VERSION = 0x01;   // Ciphertext format version
    constexpr uint8_t FORMAT_VERSION_2 = 0x02; // V2 format with scheme indicator
    constexpr uint8_t FORMAT_VERSION_3 = 0x03; // Authenticated runtime parameters
    const char *const LIB_VERSION = HCPABE_LIB_VERSION;
    const char *const DEFAULT_KEY_FORMAT = "Base64";
}
#endif

// ============================================================================
// C API - File-based Operations
// ============================================================================
#ifdef __cplusplus
extern "C"
{
#endif
    // Initialize system - create Master Key and Public Key
    LIB_API int setup(const char *path);

    // Setup with scheme selection
    LIB_API int setup_with_scheme(const char *path, CPABEScheme scheme);

    // Setup + PQC (backward compatibility)
    LIB_API int hybrid_cpabe_setup_with_pqc(const char *path);

    // Setup + PQC with scheme selection
    LIB_API int hybrid_cpabe_setup_with_pqc_scheme(const char *path, CPABEScheme scheme);

    // Generate Private Key (backward compatibility)
    LIB_API int generateSecretKey(const char *masterKeyFile,
                                  const char *attributes,
                                  const char *privateKeyFile);

    // Generate Private Key with scheme selection
    LIB_API int generateSecretKey_with_scheme(const char *masterKeyFile,
                                              const char *attributes,
                                              const char *privateKeyFile,
                                              CPABEScheme scheme);

    // Encrypt file (backward compatibility)
    LIB_API int hybrid_cpabe_encrypt(const char *publicKeyFile,
                                     const char *plaintextFile,
                                     const char *policy,
                                     const char *ciphertextFile);

    // Encrypt file with scheme selection
    LIB_API int hybrid_cpabe_encrypt_with_scheme(const char *publicKeyFile,
                                                 const char *plaintextFile,
                                                 const char *policy,
                                                 const char *ciphertextFile,
                                                 CPABEScheme scheme);

    // Decrypt file (requires attributes satisfying the policy)
    LIB_API int hybrid_cpabe_decrypt(const char *privateKeyFile,
                                     const char *ciphertextFile,
                                     const char *recovertextFile);

    // Encrypt file with PQC signature
    LIB_API int hybrid_cpabe_encrypt_and_sign(const char *publicKeyFile,
                                              const char *pqcPrivateKeyFile,
                                              const char *plaintextFile,
                                              const char *policy,
                                              const char *ciphertextFile);

    // Decrypt file and verify PQC signature
    LIB_API int hybrid_cpabe_decrypt_and_verify(const char *privateKeyFile,
                                                const char *pqcPublicKeyFile,
                                                const char *ciphertextFile,
                                                const char *recovertextFile);

    // ========================================================================
    // Buffer-based Operations (New API)
    // ========================================================================

    // Setup CP-ABE scheme from buffer
    LIB_API int hybrid_cpabe_setupBuffer_with_scheme(
        unsigned char **pkBuffer, size_t *pkLen,
        unsigned char **mskBuffer, size_t *mskLen,
        CPABEScheme scheme);

    // Setup CP-ABE + PQC scheme from buffer
    LIB_API int hybrid_cpabe_setupBuffer_with_pqc_scheme(
        unsigned char **abePkBuffer, size_t *abePkLen,
        unsigned char **abeMskBuffer, size_t *abeMskLen,
        unsigned char **pqcPkBuffer, size_t *pqcPkLen,
        unsigned char **pqcMskBuffer, size_t *pqcMskLen,
        CPABEScheme scheme);

    // Generate CP-ABE key from buffer
    LIB_API int hybrid_cpabe_genkeyBuffer_with_scheme(
        const unsigned char *mskBuffer, size_t mskLen,
        const char *attributes,
        unsigned char **skBuffer, size_t *skLen,
        CPABEScheme scheme);

    /* Provision an ABE user key plus an independent per-user signing pair in
     * the calling process. Never reuses the authority/server signing key.
     * All five output locations must be distinct, not alias inputs, and initially NULL/0. Success
     * returns an SDK ABE buffer, RAW signing public key and owned signing handle.
     * Wipe/free the ABE buffer with freeBuffer, free public bytes with freeBuffer,
     * and release the handle with digital_signature_key_free. No partial outputs
     * on failure. Attributes constrain ABE only; they do not certify the signer.
     * Both calls accept the seven HCPABE_SIGNATURE_* selectors. */
    LIB_API int hybrid_cpabe_genkeyBuffer_with_signing(
        const unsigned char *mskBuffer, size_t mskLen, const char *attributes,
        unsigned char **userKey, size_t *userKeyLen,
        unsigned char **signingPublicKey, size_t *signingPublicKeyLen,
        HCPABESignatureKey **signingKey, CPABEScheme scheme, int algorithm);

    /* CLIENT: receive an SDK user-key buffer, copy it and generate a fresh
     * signing pair locally. Requires neither master key nor server signing key.
     * Accepts 1 byte through 2 MiB of opaque ABE bytes (not an outer Base64 key FILE).
     * Transport/authenticity and ABE-key validity remain caller/backend duties;
     * this does not certify identity or cryptographically bind attributes to
     * signing keys. The output ownership/atomic-failure contract is as above.
     * Persist the signer with digital_signature_export_key if needed. */
    LIB_API int hybrid_cpabe_createUserKeysBuffer_with_signing(
        const unsigned char *userKey, size_t userKeyLen,
        unsigned char **userKeyCopy, size_t *userKeyCopyLen,
        unsigned char **signingPublicKey, size_t *signingPublicKeyLen,
        HCPABESignatureKey **signingKey, int algorithm);

    // Encrypt from buffer
    LIB_API int hybrid_cpabe_encryptBuffer(
        const unsigned char *publicKey, size_t pkLen,
        const unsigned char *plaintext, size_t ptLen,
        const char *policy,
        unsigned char **ciphertext, size_t *ctLen);

    // Encrypt buffer with scheme selection
    LIB_API int hybrid_cpabe_encryptBuffer_with_scheme(
        const unsigned char *publicKey, size_t pkLen,
        const unsigned char *plaintext, size_t ptLen,
        const char *policy,
        unsigned char **ciphertext, size_t *ctLen,
        CPABEScheme scheme);

    // Encrypt + sign with scheme selection
    LIB_API int hybrid_cpabe_encrypt_and_sign_with_scheme(
        const char *publicKeyFile,
        const char *pqcPrivateKeyFile,
        const char *plaintextFile,
        const char *policy,
        const char *ciphertextFile,
        CPABEScheme scheme);

    // Encrypt buffer + sign with scheme selection
    LIB_API int hybrid_cpabe_encryptBuffer_and_sign_with_scheme(
        const unsigned char *publicKey, size_t pkLen,
        const unsigned char *pqcPrivKey, size_t pqcPrivLen,
        const unsigned char *plaintext, size_t ptLen,
        const char *policy,
        unsigned char **ciphertext, size_t *ctLen,
        CPABEScheme scheme);

    // Encrypt buffer + sign (backward compatibility)
    LIB_API int hybrid_cpabe_encryptBuffer_and_sign(
        const unsigned char *publicKey, size_t pkLen,
        const unsigned char *pqcPrivKey, size_t pqcPrivLen,
        const unsigned char *plaintext, size_t ptLen,
        const char *policy,
        unsigned char **ciphertext, size_t *ctLen);

    // Decrypt from buffer
    LIB_API int hybrid_cpabe_decryptBuffer(
        const unsigned char *privateKey, size_t skLen,
        const unsigned char *ciphertext, size_t ctLen,
        unsigned char **plaintext, size_t *ptLen);

    // Decrypt from buffer and verify PQC signature
    LIB_API int hybrid_cpabe_decryptBuffer_and_verify(
        const unsigned char *privateKey, size_t skLen,
        const unsigned char *pqcPubKey, size_t pqcPubLen,
        const unsigned char *ciphertext, size_t ctLen,
        unsigned char **plaintext, size_t *ptLen);

    /* 6.1 additive hybrid API. AES bits={128,192,256}; ML-DSA={44,65,87}.
     * Passing 0 selects legacy defaults (256/87); scheme remains explicit.
     * Hybrid signing keys retain the legacy Base64-encoded byte format, unlike
     * raw keys used by ml_dsa_*. Output ownership is unchanged (freeBuffer).
     * These encryptors emit V3. Existing decrypt/verify APIs detect V1/V2/V3.
     * Existing encrypt/setup APIs retain their V2 and ML-DSA-87 behavior.
     * CoverCrypt ABE uses ML-KEM-768; independent ML-KEM APIs are configurable.
     */
    LIB_API int hybrid_cpabe_encryptBuffer_with_params(
        const unsigned char *pk, size_t pk_len, const unsigned char *plaintext, size_t pt_len,
        const char *policy, unsigned char **ct, size_t *ct_len, CPABEScheme scheme, int aes_key_bits);
    LIB_API int hybrid_cpabe_encryptBuffer_and_sign_with_params(
        const unsigned char *pk, size_t pk_len, const unsigned char *signing_key, size_t signing_key_len,
        const unsigned char *plaintext, size_t pt_len, const char *policy, unsigned char **ct, size_t *ct_len,
        CPABEScheme scheme, int aes_key_bits, int ml_dsa_parameter_set);
    LIB_API int hybrid_cpabe_encrypt_with_params(
        const char *pk_path, const char *plaintext_path, const char *policy, const char *ct_path,
        CPABEScheme scheme, int aes_key_bits);
    LIB_API int hybrid_cpabe_encrypt_and_sign_with_params(
        const char *pk_path, const char *signing_key_path, const char *plaintext_path,
        const char *policy, const char *ct_path, CPABEScheme scheme, int aes_key_bits, int ml_dsa_parameter_set);
    LIB_API int hybrid_cpabe_setupBuffer_with_ml_dsa(
        unsigned char **pk, size_t *pk_len, unsigned char **msk, size_t *msk_len,
        unsigned char **verification_key, size_t *verification_key_len,
        unsigned char **signing_key, size_t *signing_key_len, CPABEScheme scheme, int ml_dsa_parameter_set);
    LIB_API int hybrid_cpabe_setup_with_ml_dsa(const char *path, CPABEScheme scheme, int ml_dsa_parameter_set);
    // Writes ml-dsa_sk.key and ml-dsa_pk.key using the setup path/prefix convention.
    LIB_API int hybrid_cpabe_setup_with_signing_keys(const char *path, CPABEScheme scheme, int ml_dsa_parameter_set);
    LIB_API int hybrid_cpabe_covercrypt_ml_kem_parameter_set(void);

    // ========================================================================
    // Embedded document signatures: explicit format adapter, PDF first.
    // Buffer names and _with_params follow the established ABE API convention.
    // Old encrypt-and-sign APIs retain payload signatures and V1/V2/V3 reading.
    // New document outputs are authenticated; file outputs must not exist.
    // Ciphertext-only server signatures attest to the package, not its contents.
    // See document-signature.h for standalone embedding and profile conveniences.
    // Certificate verification is explicit; revocation is not checked implicitly.
    // ========================================================================
    LIB_API int hybrid_cpabe_encryptBuffer_and_sign_document_with_params(HCPABEDocumentFormat format, const HCPABESignatureKey *user_key,
                                                                         const unsigned char *certificate, size_t certificate_len,
                                                                         const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                                                         const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int aes_bits,
                                                                         const unsigned char *document, size_t document_len, const char *policy,
                                                                         unsigned char **ciphertext, size_t *ciphertext_len);

    LIB_API int hybrid_cpabe_decryptBuffer_and_verify_document(HCPABEDocumentFormat format, const unsigned char *abe_user_key, size_t abe_user_key_len,
                                                               const unsigned char *ciphertext, size_t ciphertext_len,
                                                               const unsigned char *expected_certificate, size_t expected_certificate_len,
                                                               size_t signature_index, uint64_t verification_time, int require_current_revision,
                                                               unsigned char **document, size_t *document_len);

    LIB_API int hybrid_cpabe_countersignBuffer_document_with_params(HCPABEDocumentFormat format, const HCPABESignatureKey *server_key,
                                                                    const unsigned char *server_certificate, size_t server_certificate_len,
                                                                    const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                                                    const unsigned char *abe_user_key, size_t abe_user_key_len,
                                                                    const unsigned char *ciphertext, size_t ciphertext_len,
                                                                    const unsigned char *user_certificate, size_t user_certificate_len, uint64_t verification_time,
                                                                    const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int aes_bits, const char *policy,
                                                                    unsigned char **updated_ciphertext, size_t *updated_ciphertext_len);

    LIB_API int hybrid_cpabe_updateBuffer_signature_document_from_detached(HCPABEDocumentFormat format, const HCPABESignatureKey *new_key,
                                                                           const unsigned char *new_certificate, size_t new_certificate_len,
                                                                           const unsigned char *document, size_t document_len, int old_algorithm,
                                                                           const unsigned char *old_pk, size_t old_pk_len, const unsigned char *old_signature, size_t old_signature_len,
                                                                           const unsigned char *old_context, size_t old_context_len,
                                                                           unsigned char **signed_pdf, size_t *signed_pdf_len);

    LIB_API int hybrid_cpabe_updateBuffer_signature_document_from_ciphertext(HCPABEDocumentFormat format, const HCPABESignatureKey *new_key,
                                                                             const unsigned char *new_certificate, size_t new_certificate_len,
                                                                             const unsigned char *abe_user_key, size_t abe_user_key_len,
                                                                             const unsigned char *old_verify_key, size_t old_verify_key_len,
                                                                             const unsigned char *ciphertext, size_t ciphertext_len,
                                                                             unsigned char **signed_pdf, size_t *signed_pdf_len);

    LIB_API int hybrid_cpabe_encrypt_and_sign_document_with_params(const char *public_key_file,
                                                                   const HCPABESignatureKey *signing_key, const char *certificate_file,
                                                                   const char *document_file, const char *policy, const char *ciphertext_file,
                                                                   HCPABEDocumentFormat format, CPABEScheme scheme, int aes_bits);

    LIB_API int hybrid_cpabe_decrypt_and_verify_document(const char *private_key_file,
                                                         const char *expected_certificate_file, const char *ciphertext_file, const char *document_file,
                                                         HCPABEDocumentFormat format, size_t signature_index, uint64_t verification_time, int require_current_revision);

    LIB_API int hybrid_cpabe_update_signature_document_from_ciphertext(const HCPABESignatureKey *new_signing_key,
                                                                       const char *new_certificate_file, const char *abe_private_key_file, const char *old_verify_key_file,
                                                                       const char *ciphertext_file, const char *document_file, HCPABEDocumentFormat format);

    LIB_API int hybrid_cpabe_signBuffer_ciphertext(const HCPABESignatureKey *server_key,
                                                   const unsigned char *ciphertext, size_t ciphertext_len,
                                                   const unsigned char *metadata, size_t metadata_len,
                                                   unsigned char **signed_envelope, size_t *signed_envelope_len);

    LIB_API int hybrid_cpabe_verifyBuffer_ciphertext(int server_algorithm,
                                                     const unsigned char *server_pk, size_t server_pk_len,
                                                     const unsigned char *envelope, size_t envelope_len,
                                                     const unsigned char *expected_metadata, size_t expected_metadata_len,
                                                     unsigned char **ciphertext, size_t *ciphertext_len);

    // ========================================================================
    // CoverCrypt JSON Configuration and Authority Growth
    // ========================================================================
    // Explicit configuration APIs never read or modify process environment.
    // mode: 0=classic, 1=post_quantum, 2=hybridized. JSON is text, not a path.
    // Returned buffers are owned by this library; release using freeBuffer.
    LIB_API int hybrid_cpabe_covercrypt_setupBuffer_from_json(
        const char *configJson, int mode, unsigned char **pkOut, size_t *pkLen,
        unsigned char **mskOut, size_t *mskOutLen);
    LIB_API int hybrid_cpabe_covercrypt_add_dimensionBuffer_with_mode(
        const unsigned char *msk, size_t mskLen, const char *dimensionJson, int mode,
        unsigned char **pkOut, size_t *pkLen, unsigned char **mskOut, size_t *mskOutLen);
    // Explicit per-authority mode; never reads process environment.
    LIB_API int hybrid_cpabe_covercrypt_add_attributeBuffer_with_mode(
        const unsigned char *msk, size_t mskLen, const char *dimension, const char *attribute,
        const char *afterOrNull, int mode, unsigned char **pkOut, size_t *pkLen,
        unsigned char **mskOut, size_t *mskOutLen);
    // Grow a CoverCrypt authority without running setup again. Input MSK is
    // unchanged. Both updated PK and MSK must be retained. New user rights
    // require a newly issued authorized user key; old keys keep old rights.
    // HCPABE_COVERCRYPT_MODE selects the mode for new attributes only.
    LIB_API int hybrid_cpabe_covercrypt_add_attributeBuffer(
        const unsigned char *msk, size_t mskLen, const char *dimension, const char *attribute,
        const char *afterOrNull, unsigned char **pkOut, size_t *pkLen,
        unsigned char **mskOut, size_t *mskOutLen);
    LIB_API int hybrid_cpabe_covercrypt_add_dimensionBuffer(
        const unsigned char *msk, size_t mskLen, const char *dimensionJson,
        unsigned char **pkOut, size_t *pkLen, unsigned char **mskOut, size_t *mskOutLen);
    // File variants write a new pair using setup's path/prefix naming. They
    // reject pre-existing output files. dimensionJson is JSON text, not a path.
    LIB_API int hybrid_cpabe_covercrypt_add_attribute(
        const char *mskFile, const char *dimension, const char *attribute,
        const char *afterOrNull, const char *outPrefix);
    LIB_API int hybrid_cpabe_covercrypt_add_dimension(
        const char *mskFile, const char *dimensionJson, const char *outPrefix);

#ifdef __cplusplus
}
#endif

#endif // HYBRID_PQ_CP_ABE_H
