// SPDX-License-Identifier: Apache-2.0
#ifndef HCPABE_DOCUMENT_SIGNATURE_H
#define HCPABE_DOCUMENT_SIGNATURE_H
#include "composite-signature.h"
#include "user-profile.h"
#include "cpabe-scheme.h"
#ifdef __cplusplus
extern "C"
{
#endif
    /* Explicit document format, authenticated in the inner envelope. PDF is the
     * first adapter; unsupported formats fail closed. See the ABE umbrella header for
     * ownership, trust, migration and server-mode contracts. No filename guessing. */

    LIB_API int user_profile_encryptBuffer_and_sign_document_with_params(HCPABEDocumentFormat format, const HCPABEUserProfile *profile,
                                                                         const unsigned char *certificate, size_t certificate_len,
                                                                         const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                                                         const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int aes_bits,
                                                                         const unsigned char *document, size_t document_len, const char *policy,
                                                                         unsigned char **ciphertext, size_t *ciphertext_len);
    LIB_API int user_profile_decryptBuffer_and_verify_document(HCPABEDocumentFormat format, const HCPABEUserProfile *profile,
                                                               const unsigned char *ciphertext, size_t ciphertext_len,
                                                               const unsigned char *expected_certificate, size_t expected_certificate_len,
                                                               size_t signature_index, uint64_t verification_time, int require_current_revision,
                                                               unsigned char **document, size_t *document_len);

    LIB_API int document_signature_sign(HCPABEDocumentFormat format, const HCPABESignatureKey *key,
                                        const unsigned char *certificate, size_t certificate_len, const unsigned char *const *chain,
                                        const size_t *chain_lens, size_t chain_count, const unsigned char *document, size_t document_len,
                                        unsigned char **signed_document, size_t *signed_document_len);
    LIB_API int user_profile_sign_document(HCPABEDocumentFormat format, const HCPABEUserProfile *profile,
                                           const unsigned char *certificate, size_t certificate_len, const unsigned char *const *chain,
                                           const size_t *chain_lens, size_t chain_count, const unsigned char *document, size_t document_len,
                                           unsigned char **signed_document, size_t *signed_document_len);
    LIB_API int document_signature_verify(HCPABEDocumentFormat format, const unsigned char *document,
                                          size_t document_len, size_t index, const unsigned char *expected_certificate, size_t expected_certificate_len,
                                          uint64_t verification_time, int require_current_revision, int *algorithm);
    LIB_API int document_signature_certificate(HCPABEDocumentFormat format, const unsigned char *document,
                                               size_t document_len, size_t index, unsigned char **certificate, size_t *certificate_len);
    /* File counterparts of the explicit embedded-document workflow. Existing
     * encrypt_and_sign/decrypt_and_verify retain the legacy payload format.
     * ABE .key inputs use existing Base64 file encoding; certificates are DER.
     * Destination must not exist. It is written only after all crypto succeeds.
     */

#ifdef __cplusplus
}
#endif
#endif
