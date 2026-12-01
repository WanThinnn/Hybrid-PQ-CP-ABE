// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"

namespace signature_workflows
{
    int hybrid_cpabe_genkeyBuffer_with_signing(const unsigned char *msk, size_t msk_len, const char *attributes,
                                               unsigned char **user, size_t *user_len, unsigned char **pk, size_t *pk_len,
                                               HCPABESignatureKey **key, CPABEScheme scheme, int algorithm);
    int hybrid_cpabe_createUserKeysBuffer_with_signing(const unsigned char *user, size_t user_len,
                                                       unsigned char **copy, size_t *copy_len, unsigned char **pk, size_t *pk_len,
                                                       HCPABESignatureKey **key, int algorithm);
    int hybrid_cpabe_encrypt_and_sign_document_with_params(const char *, const HCPABESignatureKey *, const char *, const char *,
                                                           const char *, const char *, HCPABEDocumentFormat, CPABEScheme, int);
    int hybrid_cpabe_decrypt_and_verify_document(const char *, const char *, const char *, const char *,
                                                 HCPABEDocumentFormat, size_t, uint64_t, int);
    int hybrid_cpabe_update_signature_document_from_ciphertext(const HCPABESignatureKey *, const char *, const char *, const char *,
                                                               const char *, const char *, HCPABEDocumentFormat);
    int hybrid_cpabe_signBuffer_ciphertext(const HCPABESignatureKey *server_key,
                                           const unsigned char *ciphertext, size_t ciphertext_len,
                                           const unsigned char *metadata, size_t metadata_len,
                                           unsigned char **signed_envelope, size_t *signed_envelope_len);
    int hybrid_cpabe_verifyBuffer_ciphertext(int server_algorithm,
                                             const unsigned char *server_pk, size_t server_pk_len,
                                             const unsigned char *envelope, size_t envelope_len,
                                             const unsigned char *expected_metadata, size_t expected_metadata_len,
                                             unsigned char **ciphertext, size_t *ciphertext_len);
    int hybrid_cpabe_encryptBuffer_and_sign_document_with_params(HCPABEDocumentFormat format, const HCPABESignatureKey *user_key,
                                                                 const unsigned char *certificate, size_t certificate_len,
                                                                 const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                                                 const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int aes_bits,
                                                                 const unsigned char *pdf, size_t pdf_len, const char *policy,
                                                                 unsigned char **ciphertext, size_t *ciphertext_len);
    int hybrid_cpabe_decryptBuffer_and_verify_document(HCPABEDocumentFormat format, const unsigned char *abe_user_key, size_t abe_user_key_len,
                                                       const unsigned char *ciphertext, size_t ciphertext_len,
                                                       const unsigned char *expected_certificate, size_t expected_certificate_len,
                                                       size_t signature_index, uint64_t verification_time, int require_current_revision,
                                                       unsigned char **pdf, size_t *pdf_len);
    int user_profile_encryptBuffer_and_sign_document_with_params(HCPABEDocumentFormat format, const HCPABEUserProfile *profile,
                                                                 const unsigned char *certificate, size_t certificate_len,
                                                                 const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                                                 const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int aes_bits,
                                                                 const unsigned char *pdf, size_t pdf_len, const char *policy,
                                                                 unsigned char **ciphertext, size_t *ciphertext_len);
    int user_profile_decryptBuffer_and_verify_document(HCPABEDocumentFormat format, const HCPABEUserProfile *profile,
                                                       const unsigned char *ciphertext, size_t ciphertext_len,
                                                       const unsigned char *expected_certificate, size_t expected_certificate_len,
                                                       size_t signature_index, uint64_t verification_time, int require_current_revision,
                                                       unsigned char **pdf, size_t *pdf_len);
    int hybrid_cpabe_countersignBuffer_document_with_params(HCPABEDocumentFormat format, const HCPABESignatureKey *server_key,
                                                            const unsigned char *server_certificate, size_t server_certificate_len,
                                                            const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                                            const unsigned char *abe_user_key, size_t abe_user_key_len,
                                                            const unsigned char *ciphertext, size_t ciphertext_len,
                                                            const unsigned char *user_certificate, size_t user_certificate_len, uint64_t verification_time,
                                                            const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int aes_bits, const char *policy,
                                                            unsigned char **updated_ciphertext, size_t *updated_ciphertext_len);
    int hybrid_cpabe_updateBuffer_signature_document_from_detached(HCPABEDocumentFormat format, const HCPABESignatureKey *new_key,
                                                                   const unsigned char *new_certificate, size_t new_certificate_len,
                                                                   const unsigned char *pdf, size_t pdf_len, int old_algorithm,
                                                                   const unsigned char *old_pk, size_t old_pk_len, const unsigned char *old_signature, size_t old_signature_len,
                                                                   const unsigned char *old_context, size_t old_context_len,
                                                                   unsigned char **signed_pdf, size_t *signed_pdf_len);
    int hybrid_cpabe_updateBuffer_signature_document_from_ciphertext(HCPABEDocumentFormat format, const HCPABESignatureKey *new_key,
                                                                     const unsigned char *new_certificate, size_t new_certificate_len,
                                                                     const unsigned char *abe_user_key, size_t abe_user_key_len,
                                                                     const unsigned char *old_verify_key, size_t old_verify_key_len,
                                                                     const unsigned char *ciphertext, size_t ciphertext_len,
                                                                     unsigned char **signed_pdf, size_t *signed_pdf_len);
}
