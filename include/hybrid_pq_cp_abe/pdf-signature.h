// SPDX-License-Identifier: Apache-2.0
#ifndef HCPABE_PDF_SIGNATURE_H
#define HCPABE_PDF_SIGNATURE_H
#include "composite-signature.h"
#include "user-profile.h"
#ifdef __cplusplus
extern "C"
{
#endif
    /* DER X.509. issue uses issuer_key; NULL issuer_certificate means self-sign,
     * requiring subject public key == issuer_key public key. Names are RFC4514.
     * Times are Unix seconds. Certificate identity/trust is not implicit.
     * Byte outputs use freeBuffer. All output locations distinct, initially NULL/0.
     */
    LIB_API int signature_certificate_issue(const HCPABESignatureKey *issuer_key,
                                            int subject_algorithm, const unsigned char *subject_pk, size_t subject_pk_len,
                                            const char *subject_name, uint64_t not_before, uint64_t not_after, int is_ca,
                                            const unsigned char *issuer_certificate, size_t issuer_certificate_len,
                                            unsigned char **certificate, size_t *certificate_len);
    LIB_API int signature_csr_create(const HCPABESignatureKey *key, const char *subject_name,
                                     unsigned char **csr, size_t *csr_len);
    LIB_API int user_profile_csr(const HCPABEUserProfile *profile, const char *subject_name,
                                 unsigned char **csr, size_t *csr_len);
    LIB_API int signature_csr_verify(const unsigned char *csr, size_t csr_len, int algorithm,
                                     const unsigned char *expected_pk, size_t expected_pk_len);
    /* Ordered intermediates exclude leaf and anchor. Restricted explicit-chain
     * validation, all signatures/time/CA/keyUsage/pathLen checked. Unsupported
     * constraints fail closed. Revocation/OCSP/CRL and general path building are
     * NOT performed. Anchor must be supplied by the caller through a trusted path.
     */
    LIB_API int signature_certificate_verify_chain(const unsigned char *leaf, size_t leaf_len,
                                                   const unsigned char *const *intermediates, const size_t *intermediate_lens, size_t count,
                                                   const unsigned char *anchor, size_t anchor_len, uint64_t verification_time);
    typedef enum
    {
        HCPABE_REVOCATION_UNKNOWN = 0,
        HCPABE_REVOCATION_GOOD = 1,
        HCPABE_REVOCATION_REVOKED = 2
    } HCPABERevocationStatus;
    /* Offline DER v2 complete, direct CRLs only. Checks certificate/CRL signatures,
     * issuer name, CA/cRLSign, thisUpdate/nextUpdate and serial. No network access.
     * Delta/indirect/scoped CRLs, unsupported critical extensions and certificate
     * distribution-point scopes fail closed. Stale/future/missing-nextUpdate CRLs
     * yield UNKNOWN; GOOD only means absent from a valid, applicable complete CRL.
     * Issuer must separately be trusted (e.g. explicit chain validation).
     * On any error status remains UNKNOWN. Every output slot must be distinct.
     */
    LIB_API int signature_certificate_check_crl(const unsigned char *certificate, size_t certificate_len,
                                                const unsigned char *issuer, size_t issuer_len, const unsigned char *crl, size_t crl_len,
                                                uint64_t verification_time, int *status);
    /* First validates the existing explicit-chain profile, then each non-anchor
     * edge. Supply one CRL per edge in leaf-to-anchor order (count+1), or count
     * when leaf equals anchor and count==0. Empty entries yield UNKNOWN.
     * REVOKED takes precedence over UNKNOWN, which takes precedence over GOOD.
     */
    LIB_API int signature_certificate_verify_chain_with_crls(const unsigned char *leaf, size_t leaf_len,
                                                             const unsigned char *const *intermediates, const size_t *intermediate_lens, size_t count,
                                                             const unsigned char *anchor, size_t anchor_len,
                                                             const unsigned char *const *crls, const size_t *crl_lens, size_t crl_count,
                                                             uint64_t verification_time, int *status);
    /* Sign only approval PDFs without certification/field-lock restrictions.
     * Existing signatures are verified before/after appending. No implicit PKIX
     * trust is conferred on existing signers. Seven algorithms supported. */
    LIB_API int pdf_signature_sign(const HCPABESignatureKey *key,
                                   const unsigned char *certificate, size_t certificate_len,
                                   const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                   const unsigned char *pdf, size_t pdf_len, unsigned char **signed_pdf, size_t *signed_pdf_len);
    /* Verify one signature against an explicitly PINNED leaf certificate, check
     * its validity at verification_time, and optionally require final revision
     * coverage. Returns algorithm only on success. No revocation is checked.
     * Use extract_certificate + verify_chain for ordered-chain trust validation.
     */
    LIB_API int pdf_signature_verify(const unsigned char *pdf, size_t pdf_len, size_t index,
                                     const unsigned char *expected_certificate, size_t expected_certificate_len,
                                     uint64_t verification_time, int require_current_revision, int *algorithm);
    LIB_API int pdf_signature_certificate(const unsigned char *pdf, size_t pdf_len, size_t index,
                                          unsigned char **certificate, size_t *certificate_len);
    LIB_API int user_profile_certificate(const HCPABEUserProfile *profile, const char *subject_name,
                                         uint64_t not_before, uint64_t not_after, int is_ca, unsigned char **certificate, size_t *certificate_len);
    LIB_API int user_profile_sign_pdf(const HCPABEUserProfile *profile,
                                      const unsigned char *certificate, size_t certificate_len,
                                      const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                      const unsigned char *pdf, size_t pdf_len, unsigned char **signed_pdf, size_t *signed_pdf_len);
    /* Import existing raw ML-DSA setup keys (decode the legacy Base64 layer first).
     * Checks a proof of possession before returning a handle. No new keys. */
    LIB_API int digital_signature_import_ml_dsa(int parameter,
                                                const unsigned char *pk, size_t pk_len, const unsigned char *sk, size_t sk_len,
                                                HCPABESignatureKey **key);
#ifdef __cplusplus
}
#endif
#endif
