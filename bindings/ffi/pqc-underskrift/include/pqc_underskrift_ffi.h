// SPDX-License-Identifier: Apache-2.0
#ifndef HYBRID_PQC_UNDERSKRIFT_FFI_H
#define HYBRID_PQC_UNDERSKRIFT_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

    enum
    {
        PQPDF_OK = 0,
        PQPDF_INVALID_INPUT = -1,
        PQPDF_ERROR = -2,
        PQPDF_PANIC = -3,
        PQPDF_NOT_FOUND = -4
    };
    enum
    {
        PQPDF_MLDSA44_ED25519 = 0,
        PQPDF_MLDSA65_ED25519 = 1,
        PQPDF_MLDSA87_ED448 = 2,
        PQPDF_MLDSA87_ECDSA_P384 = 3
    };

    typedef struct pqpdf_prepared pqpdf_prepared;

    typedef struct
    {
        uint8_t *data;
        size_t len;
    } pqpdf_buffer;

    typedef struct
    {
        int32_t algorithm;
        int32_t covers_current_document;
        pqpdf_buffer attrs_hash;
        pqpdf_buffer signature;
        pqpdf_buffer certificate_der;
    } pqpdf_verification;

    typedef struct {
        int32_t algorithm, signature_algorithm, is_ca, path_limit;
        uint64_t not_before, not_after;
        pqpdf_buffer public_key, tbs, signature, subject, issuer;
    } pqcert_information;
    int32_t pqcert_prepare(const uint8_t *pk, size_t pk_len, int32_t algorithm,
        const uint8_t *subject, size_t subject_len, const uint8_t *serial, size_t serial_len,
        uint64_t not_before, uint64_t not_after, int32_t is_ca,
        const uint8_t *issuer, size_t issuer_len, int32_t issuer_algorithm, pqpdf_buffer *tbs);
    int32_t pqcert_finalize(const uint8_t *tbs, size_t tbs_len,
        const uint8_t *signature, size_t signature_len, pqpdf_buffer *certificate);
    int32_t pqcert_inspect(const uint8_t *der, size_t len, pqcert_information *information);
    void pqcert_information_free(pqcert_information *information);
    int32_t pqcsr_prepare(const uint8_t *pk, size_t pk_len, int32_t algorithm,
        const uint8_t *subject, size_t subject_len, pqpdf_buffer *info);
    int32_t pqcsr_finalize(const uint8_t *info, size_t info_len, int32_t algorithm,
        const uint8_t *signature, size_t signature_len, pqpdf_buffer *csr);
    int32_t pqcsr_inspect(const uint8_t *der, size_t len, pqcert_information *information);

    /*
     * C ABI for the keyless PDF/CMS engine. No private key ever enters this bridge.
     *
     * All input pointers must be valid for the stated lengths and remain alive
     * throughout their call; nonzero lengths require non-NULL pointers.
     * Outputs must be distinct, initialized to NULL/0; do not alias input memory.
     *
     * Selectors 0..3 use Composite RFC 10073/10082; 44/65/87 use pure ML-DSA CMS
     * (RFC 9882). The historical attrs_hash field contains the signing input:
     * Composite: PH(DER(SignedAttrs)), 64 bytes, for SignPreHashed/VerifyPreHashed
     * with ctx="" and the correct label. Pure ML-DSA: full DER SignedAttrs, to be
     * signed/verified without prehash and with an empty context. Do not pass a
     * Composite prehash directly to generic OQS_SIG_sign.
     *
     * Certificate input is DER X.509 whose SPKI declares the selected algorithm OID.
     * chain is an optional array of DER certificates; pass NULL and chain_count=0
     * for no chain. chain_lens must have chain_count elements.
     *
     * The returned opaque prepare state must not be shared, copied, or used after
     * finalize or free. Finalize consumes it and nulls *state even on failure.
     * On invalid input, *state is left unchanged unless finalization begins.
     * Call pqpdf_prepared_free(&state) to abandon preparation.
     * Free all output bytes with pqpdf_buffer_free, never free/delete.
     * pqpdf_last_error() returns a thread-local string until the next bridge call
     * on the same thread. Exported functions catch Rust panics.
     */

    /* Prepare an incremental PDF update adding one invisible CMS signature. */
    int32_t pqpdf_prepare(
        const uint8_t *pdf, size_t pdf_len,
        const uint8_t *certificate_der, size_t certificate_len,
        const uint8_t *const *chain, const size_t *chain_lens, size_t chain_count,
        int32_t algorithm,
        pqpdf_prepared **state,
        pqpdf_buffer *attrs_hash);

    /* Once finalization begins, consumes/clears *state. Signature is raw ML-DSA
     * or the RFC 10073 Composite encoding according to the selected algorithm. */
    int32_t pqpdf_finalize(
        pqpdf_prepared **state,
        const uint8_t *signature, size_t signature_len,
        pqpdf_buffer *signed_pdf);

    /* Extract structurally validated signing inputs for SDK verification.
     * index is zero-based among supported ML-DSA/Composite CMS signatures.
     * A return of PQPDF_OK means only structural/digest checks passed, NOT valid
     * cryptography, key ownership, PKIX trust, revocation or timestamp status. */
    int32_t pqpdf_extract(
        const uint8_t *signed_pdf, size_t pdf_len,
        size_t index, pqpdf_verification *result);

    void pqpdf_prepared_free(pqpdf_prepared **state);
    void pqpdf_buffer_free(pqpdf_buffer *buffer);
    void pqpdf_verification_free(pqpdf_verification *verification);
    const char *pqpdf_last_error(void);

#ifdef __cplusplus
}
#endif
#endif
