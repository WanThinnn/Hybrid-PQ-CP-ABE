// SPDX-License-Identifier: Apache-2.0
#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"
#include "core/abe-internal.h"
#include "security/workflows/signature-workflow-internal.h"

#ifdef _MSC_VER
#include <malloc.h>
#include <stdarg.h>
#include <stdio.h>

extern "C"
{
    void *__mingw_aligned_malloc(size_t size, size_t alignment)
    {
        return _aligned_malloc(size, alignment);
    }
    void __mingw_aligned_free(void *memblock)
    {
        _aligned_free(memblock);
    }
    int __mingw_fprintf(FILE *const file, const char *format, ...)
    {
        va_list args;
        va_start(args, format);
        int ret = vfprintf(file, format, args);
        va_end(args);
        return ret;
    }
}
#pragma comment(linker, "/alternatename:___chkstk_ms=__chkstk")
#endif

const char *getVersion(void)
{
    return HybridCPABE::LIB_VERSION;
}

int hybrid_cpabe_covercrypt_setupBuffer_from_json(const char *json, int mode,
                                                  unsigned char **pkOut, size_t *pkLen, unsigned char **mskOut, size_t *mskOutLen)
{
    return covercrypt_setupBuffer_from_json(json, mode, pkOut, pkLen, mskOut, mskOutLen);
}

int hybrid_cpabe_covercrypt_add_dimensionBuffer_with_mode(const unsigned char *msk, size_t mskLen,
                                                          const char *json, int mode, unsigned char **pkOut, size_t *pkLen, unsigned char **mskOut, size_t *mskOutLen)
{
    return covercrypt_add_dimensionBuffer_with_mode(msk, mskLen, json, mode, pkOut, pkLen, mskOut, mskOutLen);
}

int hybrid_cpabe_covercrypt_add_attributeBuffer_with_mode(const unsigned char *msk, size_t mskLen,
    const char *dimension, const char *attribute, const char *after, int mode,
    unsigned char **pkOut, size_t *pkLen, unsigned char **mskOut, size_t *mskOutLen)
{
    return covercrypt_add_attributeBuffer_with_mode(msk, mskLen, dimension, attribute, after, mode, pkOut, pkLen, mskOut, mskOutLen);
}

int hybrid_cpabe_covercrypt_add_attributeBuffer(const unsigned char *msk, size_t mskLen,
                                                const char *dimension, const char *attribute, const char *after, unsigned char **pkOut,
                                                size_t *pkLen, unsigned char **mskOut, size_t *mskOutLen)
{
    return covercrypt_add_attributeBuffer(msk, mskLen, dimension, attribute, after, pkOut, pkLen, mskOut, mskOutLen);
}

int hybrid_cpabe_covercrypt_add_dimensionBuffer(const unsigned char *msk, size_t mskLen,
                                                const char *json, unsigned char **pkOut, size_t *pkLen, unsigned char **mskOut, size_t *mskOutLen)
{
    return covercrypt_add_dimensionBuffer(msk, mskLen, json, pkOut, pkLen, mskOut, mskOutLen);
}

int hybrid_cpabe_covercrypt_add_attribute(const char *mskFile, const char *dimension,
                                          const char *attribute, const char *after, const char *outPrefix)
{
    return covercrypt_add_attribute(mskFile, dimension, attribute, after, outPrefix);
}

int hybrid_cpabe_covercrypt_add_dimension(const char *mskFile, const char *json, const char *outPrefix)
{
    return covercrypt_add_dimension(mskFile, json, outPrefix);
}

const char *getErrorMessage(int errorCode)
{
    switch (errorCode)
    {
    case HCPABE_SUCCESS:
        return "Success";
    case HCPABE_ERR_FILE_NOT_FOUND:
        return "File not found";
    case HCPABE_ERR_INVALID_KEY:
        return "Invalid key";
    case HCPABE_ERR_POLICY_MISMATCH:
        return "Policy mismatch - attributes do not satisfy policy";
    case HCPABE_ERR_CRYPTO_FAILED:
        return "Cryptographic operation failed";
    case HCPABE_ERR_INVALID_PARAM:
        return "Invalid parameter";
    case HCPABE_ERR_MEMORY:
        return "Memory allocation failed";
    case HCPABE_ERR_UNSUPPORTED_FORMAT:
        return "Unsupported format";
    case HCPABE_ERR_VERSION_MISMATCH:
        return "Ciphertext format version mismatch";
    case HCPABE_ERR_SIGNATURE_INVALID:
        return "Signature invalid";
    default:
        return "Unknown error";
    }
}

void freeBuffer(unsigned char *buffer)
{
    if (buffer != nullptr)
    {
        free(buffer);
    }
}

int setup_with_scheme(const char *path, CPABEScheme scheme)
{
    return setup_with_scheme_impl(path, scheme);
}

int setup(const char *path)
{
    return setup_impl(path);
}

int hybrid_cpabe_setupBuffer_with_scheme(unsigned char **pkBuffer, size_t *pkLen, unsigned char **mskBuffer,
                                         size_t *mskLen, CPABEScheme scheme)
{
    return hybrid_cpabe_setupBuffer_with_scheme_impl(pkBuffer, pkLen, mskBuffer, mskLen, scheme);
}

int hybrid_cpabe_setup_with_pqc_scheme(const char *path, CPABEScheme scheme)
{
    return hybrid_cpabe_setup_with_pqc_scheme_impl(path, scheme);
}

int hybrid_cpabe_setup_with_pqc(const char *path)
{
    return hybrid_cpabe_setup_with_pqc_impl(path);
}

int hybrid_cpabe_setupBuffer_with_pqc_scheme(unsigned char **abePkBuffer, size_t *abePkLen,
                                             unsigned char **abeMskBuffer, size_t *abeMskLen,
                                             unsigned char **pqcPkBuffer, size_t *pqcPkLen,
                                             unsigned char **pqcMskBuffer, size_t *pqcMskLen, CPABEScheme scheme)
{
    return hybrid_cpabe_setupBuffer_with_pqc_scheme_impl(abePkBuffer, abePkLen, abeMskBuffer, abeMskLen, pqcPkBuffer,
                                                         pqcPkLen, pqcMskBuffer, pqcMskLen, scheme);
}

int generateSecretKey_with_scheme(const char *masterKeyFile, const char *attributes, const char *privateKeyFile,
                                  CPABEScheme scheme)
{
    return generateSecretKey_with_scheme_impl(masterKeyFile, attributes, privateKeyFile, scheme);
}

int generateSecretKey(const char *masterKeyFile, const char *attributes, const char *privateKeyFile)
{
    return generateSecretKey_impl(masterKeyFile, attributes, privateKeyFile);
}

int hybrid_cpabe_genkeyBuffer_with_scheme(const unsigned char *mskBuffer, size_t mskLen, const char *attributes,
                                          unsigned char **skBuffer, size_t *skLen, CPABEScheme scheme)
{
    return hybrid_cpabe_genkeyBuffer_with_scheme_impl(mskBuffer, mskLen, attributes, skBuffer, skLen, scheme);
}

int hybrid_cpabe_encryptBuffer_with_scheme(const unsigned char *publicKey, size_t pkLen, const unsigned char *plaintext,
                                           size_t ptLen, const char *policy, unsigned char **ciphertext, size_t *ctLen,
                                           CPABEScheme scheme)
{
    return hybrid_cpabe_encryptBuffer_with_scheme_impl(publicKey, pkLen, plaintext, ptLen, policy, ciphertext, ctLen,
                                                       scheme);
}

int hybrid_cpabe_encryptBuffer(const unsigned char *publicKey, size_t pkLen, const unsigned char *plaintext,
                               size_t ptLen, const char *policy, unsigned char **ciphertext, size_t *ctLen)
{
    return hybrid_cpabe_encryptBuffer_impl(publicKey, pkLen, plaintext, ptLen, policy, ciphertext, ctLen);
}

int hybrid_cpabe_encrypt_with_scheme(const char *publicKeyFile, const char *plaintextFile, const char *policy,
                                     const char *ciphertextFile, CPABEScheme scheme)
{
    return hybrid_cpabe_encrypt_with_scheme_impl(publicKeyFile, plaintextFile, policy, ciphertextFile, scheme);
}

int hybrid_cpabe_encrypt(const char *publicKeyFile, const char *plaintextFile, const char *policy,
                         const char *ciphertextFile)
{
    return hybrid_cpabe_encrypt_impl(publicKeyFile, plaintextFile, policy, ciphertextFile);
}

int hybrid_cpabe_encryptBuffer_and_sign_with_scheme(const unsigned char *publicKey, size_t pkLen,
                                                    const unsigned char *pqcPrivKey, size_t pqcPrivLen,
                                                    const unsigned char *plaintext, size_t ptLen, const char *policy,
                                                    unsigned char **ciphertext, size_t *ctLen, CPABEScheme scheme)
{
    return hybrid_cpabe_encryptBuffer_and_sign_with_scheme_impl(publicKey, pkLen, pqcPrivKey, pqcPrivLen, plaintext,
                                                                ptLen, policy, ciphertext, ctLen, scheme);
}

int hybrid_cpabe_encryptBuffer_and_sign(const unsigned char *publicKey, size_t pkLen, const unsigned char *pqcPrivKey,
                                        size_t pqcPrivLen, const unsigned char *plaintext, size_t ptLen,
                                        const char *policy, unsigned char **ciphertext, size_t *ctLen)
{
    return hybrid_cpabe_encryptBuffer_and_sign_impl(publicKey, pkLen, pqcPrivKey, pqcPrivLen, plaintext, ptLen, policy,
                                                    ciphertext, ctLen);
}

int hybrid_cpabe_encrypt_and_sign_with_scheme(const char *publicKeyFile, const char *pqcPrivateKeyFile,
                                              const char *plaintextFile, const char *policy, const char *ciphertextFile,
                                              CPABEScheme scheme)
{
    return hybrid_cpabe_encrypt_and_sign_with_scheme_impl(publicKeyFile, pqcPrivateKeyFile, plaintextFile, policy,
                                                          ciphertextFile, scheme);
}

int hybrid_cpabe_encrypt_and_sign(const char *publicKeyFile, const char *pqcPrivateKeyFile, const char *plaintextFile,
                                  const char *policy, const char *ciphertextFile)
{
    // Legacy payload signature. For embedded signatures use the explicit
    // hybrid_cpabe_encrypt_and_sign_document_with_params API below with a document adapter.
    return hybrid_cpabe_encrypt_and_sign_impl(publicKeyFile, pqcPrivateKeyFile, plaintextFile, policy, ciphertextFile);
}

int hybrid_cpabe_decryptBuffer(const unsigned char *privateKey, size_t skLen, const unsigned char *ciphertext,
                               size_t ctLen, unsigned char **plaintext, size_t *ptLen)
{
    return hybrid_cpabe_decryptBuffer_impl(privateKey, skLen, ciphertext, ctLen, plaintext, ptLen);
}

int hybrid_cpabe_decrypt(const char *privateKeyFile, const char *ciphertextFile, const char *recovertextFile)
{
    return hybrid_cpabe_decrypt_impl(privateKeyFile, ciphertextFile, recovertextFile);
}

int hybrid_cpabe_decryptBuffer_and_verify(const unsigned char *privateKey, size_t skLen, const unsigned char *pqcPubKey,
                                          size_t pqcPubLen, const unsigned char *ciphertext, size_t ctLen,
                                          unsigned char **plaintext, size_t *ptLen)
{
    return hybrid_cpabe_decryptBuffer_and_verify_impl(privateKey, skLen, pqcPubKey, pqcPubLen, ciphertext, ctLen,
                                                      plaintext, ptLen);
}

int hybrid_cpabe_decrypt_and_verify(const char *privateKeyFile, const char *pqcPublicKeyFile,
                                    const char *ciphertextFile, const char *recovertextFile)
{
    // Legacy payload verification; document adapters preserve embedded signatures
    // through hybrid_cpabe_decrypt_and_verify_document instead.
    return hybrid_cpabe_decrypt_and_verify_impl(privateKeyFile, pqcPublicKeyFile, ciphertextFile, recovertextFile);
}

// PDF/signature workflow facade. Existing encrypt-and-sign APIs above retain
// their legacy payload semantics. The explicit PDF APIs preserve embedded CMS.
// Untrusted servers sign opaque ciphertext; trusted countersigning requires ABE access.

// Untrusted server: attest to ciphertext and request metadata, without plaintext.
int hybrid_cpabe_signBuffer_ciphertext(const HCPABESignatureKey *server_key,
                                       const unsigned char *ciphertext, size_t ciphertext_len,
                                       const unsigned char *metadata, size_t metadata_len,
                                       unsigned char **signed_envelope, size_t *signed_envelope_len)
{
    return signature_workflows::hybrid_cpabe_signBuffer_ciphertext(server_key, ciphertext, ciphertext_len, metadata, metadata_len, signed_envelope, signed_envelope_len);
}

// Recipient: verify pinned server key and expected request metadata BEFORE decrypting.
int hybrid_cpabe_verifyBuffer_ciphertext(int server_algorithm,
                                         const unsigned char *server_pk, size_t server_pk_len,
                                         const unsigned char *envelope, size_t envelope_len,
                                         const unsigned char *expected_metadata, size_t expected_metadata_len,
                                         unsigned char **ciphertext, size_t *ciphertext_len)
{
    return signature_workflows::hybrid_cpabe_verifyBuffer_ciphertext(server_algorithm, server_pk, server_pk_len, envelope, envelope_len, expected_metadata, expected_metadata_len, ciphertext, ciphertext_len);
}

// User: embed a PDF signature, bind policy/parameters, then encrypt through ABE.

// Recipient: authenticate the package and pinned PDF signature before returning PDF bytes.

// Profile entry point; user signing key stays independent of server keys.

// Profile entry point using its ABE user key, without signing again.

// Trusted agency: decrypt, verify user, append agency signature, then re-encrypt.

// Migration: verify a signature over the original PDF bytes before applying new CMS.

// Migration: verify the original V1/V2/V3 signed payload before applying new PDF CMS.

// Format-neutral document entry points. PDF is the first adapter; later
// OOXML and other adapters do not change the ABE or ciphertext-signing layer.

int hybrid_cpabe_encrypt_and_sign_document_with_params(const char *public_file, const HCPABESignatureKey *key,
                                                       const char *certificate_file, const char *document_file, const char *policy, const char *ciphertext_file,
                                                       HCPABEDocumentFormat format, CPABEScheme scheme, int aes_bits)
{
    return signature_workflows::hybrid_cpabe_encrypt_and_sign_document_with_params(public_file, key, certificate_file,
                                                                                   document_file, policy, ciphertext_file, format, scheme, aes_bits);
}

int hybrid_cpabe_decrypt_and_verify_document(const char *private_file, const char *certificate_file,
                                             const char *ciphertext_file, const char *document_file, HCPABEDocumentFormat format,
                                             size_t signature_index, uint64_t verification_time, int require_current_revision)
{
    return signature_workflows::hybrid_cpabe_decrypt_and_verify_document(private_file, certificate_file,
                                                                         ciphertext_file, document_file, format, signature_index, verification_time, require_current_revision);
}

int hybrid_cpabe_update_signature_document_from_ciphertext(const HCPABESignatureKey *key, const char *certificate_file,
                                                           const char *abe_file, const char *verify_file, const char *ciphertext_file, const char *document_file, HCPABEDocumentFormat format)
{
    return signature_workflows::hybrid_cpabe_update_signature_document_from_ciphertext(key, certificate_file, abe_file,
                                                                                       verify_file, ciphertext_file, document_file, format);
}

int hybrid_cpabe_encryptBuffer_and_sign_document_with_params(HCPABEDocumentFormat format, const HCPABESignatureKey *user_key,
                                                             const unsigned char *certificate, size_t certificate_len,
                                                             const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                                             const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int aes_bits,
                                                             const unsigned char *pdf, size_t pdf_len, const char *policy,
                                                             unsigned char **ciphertext, size_t *ciphertext_len)
{
    return signature_workflows::hybrid_cpabe_encryptBuffer_and_sign_document_with_params(format, user_key, certificate, certificate_len, chain, chain_lens, chain_count, abe_pk, abe_pk_len, scheme, aes_bits, pdf, pdf_len, policy, ciphertext, ciphertext_len);
}

int hybrid_cpabe_decryptBuffer_and_verify_document(HCPABEDocumentFormat format, const unsigned char *abe_user_key, size_t abe_user_key_len,
                                                   const unsigned char *ciphertext, size_t ciphertext_len,
                                                   const unsigned char *expected_certificate, size_t expected_certificate_len,
                                                   size_t signature_index, uint64_t verification_time, int require_current_revision,
                                                   unsigned char **pdf, size_t *pdf_len)
{
    return signature_workflows::hybrid_cpabe_decryptBuffer_and_verify_document(format, abe_user_key, abe_user_key_len, ciphertext, ciphertext_len, expected_certificate, expected_certificate_len, signature_index, verification_time, require_current_revision, pdf, pdf_len);
}

int user_profile_encryptBuffer_and_sign_document_with_params(HCPABEDocumentFormat format, const HCPABEUserProfile *profile,
                                                             const unsigned char *certificate, size_t certificate_len,
                                                             const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                                             const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int aes_bits,
                                                             const unsigned char *pdf, size_t pdf_len, const char *policy,
                                                             unsigned char **ciphertext, size_t *ciphertext_len)
{
    return signature_workflows::user_profile_encryptBuffer_and_sign_document_with_params(format, profile, certificate, certificate_len, chain, chain_lens, chain_count, abe_pk, abe_pk_len, scheme, aes_bits, pdf, pdf_len, policy, ciphertext, ciphertext_len);
}

int user_profile_decryptBuffer_and_verify_document(HCPABEDocumentFormat format, const HCPABEUserProfile *profile,
                                                   const unsigned char *ciphertext, size_t ciphertext_len,
                                                   const unsigned char *expected_certificate, size_t expected_certificate_len,
                                                   size_t signature_index, uint64_t verification_time, int require_current_revision,
                                                   unsigned char **pdf, size_t *pdf_len)
{
    return signature_workflows::user_profile_decryptBuffer_and_verify_document(format, profile, ciphertext, ciphertext_len, expected_certificate, expected_certificate_len, signature_index, verification_time, require_current_revision, pdf, pdf_len);
}

int hybrid_cpabe_countersignBuffer_document_with_params(HCPABEDocumentFormat format, const HCPABESignatureKey *server_key,
                                                        const unsigned char *server_certificate, size_t server_certificate_len,
                                                        const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                                        const unsigned char *abe_user_key, size_t abe_user_key_len,
                                                        const unsigned char *ciphertext, size_t ciphertext_len,
                                                        const unsigned char *user_certificate, size_t user_certificate_len, uint64_t verification_time,
                                                        const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int aes_bits, const char *policy,
                                                        unsigned char **updated_ciphertext, size_t *updated_ciphertext_len)
{
    return signature_workflows::hybrid_cpabe_countersignBuffer_document_with_params(format, server_key, server_certificate, server_certificate_len, chain, chain_lens, chain_count, abe_user_key, abe_user_key_len, ciphertext, ciphertext_len, user_certificate, user_certificate_len, verification_time, abe_pk, abe_pk_len, scheme, aes_bits, policy, updated_ciphertext, updated_ciphertext_len);
}

int hybrid_cpabe_updateBuffer_signature_document_from_detached(HCPABEDocumentFormat format, const HCPABESignatureKey *new_key,
                                                               const unsigned char *new_certificate, size_t new_certificate_len,
                                                               const unsigned char *pdf, size_t pdf_len, int old_algorithm,
                                                               const unsigned char *old_pk, size_t old_pk_len, const unsigned char *old_signature, size_t old_signature_len,
                                                               const unsigned char *old_context, size_t old_context_len,
                                                               unsigned char **signed_pdf, size_t *signed_pdf_len)
{
    return signature_workflows::hybrid_cpabe_updateBuffer_signature_document_from_detached(format, new_key, new_certificate, new_certificate_len, pdf, pdf_len, old_algorithm, old_pk, old_pk_len, old_signature, old_signature_len, old_context, old_context_len, signed_pdf, signed_pdf_len);
}

int hybrid_cpabe_updateBuffer_signature_document_from_ciphertext(HCPABEDocumentFormat format, const HCPABESignatureKey *new_key,
                                                                 const unsigned char *new_certificate, size_t new_certificate_len,
                                                                 const unsigned char *abe_user_key, size_t abe_user_key_len,
                                                                 const unsigned char *old_verify_key, size_t old_verify_key_len,
                                                                 const unsigned char *ciphertext, size_t ciphertext_len,
                                                                 unsigned char **signed_pdf, size_t *signed_pdf_len)
{
    return signature_workflows::hybrid_cpabe_updateBuffer_signature_document_from_ciphertext(format, new_key, new_certificate, new_certificate_len, abe_user_key, abe_user_key_len, old_verify_key, old_verify_key_len, ciphertext, ciphertext_len, signed_pdf, signed_pdf_len);
}

// Provisioner path: independent per-user signing keys, never the agency pair.
int hybrid_cpabe_genkeyBuffer_with_signing(const unsigned char *msk, size_t msk_len,
                                           const char *attributes, unsigned char **user, size_t *user_len,
                                           unsigned char **pk, size_t *pk_len, HCPABESignatureKey **key,
                                           CPABEScheme scheme, int algorithm)
{
    return signature_workflows::hybrid_cpabe_genkeyBuffer_with_signing(msk, msk_len, attributes, user, user_len, pk, pk_len, key, scheme, algorithm);
}

// Client path: accepts only the issued ABE key; generates the signer locally.
int hybrid_cpabe_createUserKeysBuffer_with_signing(const unsigned char *user, size_t user_len,
                                                   unsigned char **copy, size_t *copy_len, unsigned char **pk, size_t *pk_len,
                                                   HCPABESignatureKey **key, int algorithm)
{
    return signature_workflows::hybrid_cpabe_createUserKeysBuffer_with_signing(user, user_len, copy, copy_len, pk, pk_len, key, algorithm);
}
