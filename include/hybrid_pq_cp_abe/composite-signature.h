// SPDX-License-Identifier: Apache-2.0
#ifndef HCPABE_COMPOSITE_SIGNATURE_H
#define HCPABE_COMPOSITE_SIGNATURE_H

#include "api.h"
#include "crypto-params.h"

#ifdef __cplusplus
extern "C"
{
#endif

    /* Four RFC 10073 Composite algorithms (IDs in crypto-params.h).
     * Public keys/signatures use RFC component concatenation. Private keys are
     * opaque process-local handles, not serialized RFC ML-DSA seed keys.
     * Free byte outputs with freeBuffer; release each key handle once. Never copy
     * or use a freed handle, or free it during another call. Inputs stay alive
     * during calls; outputs must be distinct, initially NULL/0 and not alias inputs.
     * Context length is 0..255; CMS RFC 10082 requires an empty context.
     * Prehashed APIs take 64 bytes: SHAKE256(message,64) for Ed448, SHA-512 for
     * the other composites. Both components must verify. No PKIX trust is checked.
     */
    typedef struct HCPABECompositeKey HCPABECompositeKey;
    LIB_API int composite_signature_generate_keypair(int algorithm,
                                                     unsigned char **pk, size_t *pk_len, HCPABECompositeKey **key);
    LIB_API void composite_signature_key_free(HCPABECompositeKey *key);
    LIB_API int composite_signature_sign(const HCPABECompositeKey *key,
                                         const unsigned char *message, size_t message_len,
                                         const unsigned char *context, size_t context_len,
                                         unsigned char **signature, size_t *signature_len);
    LIB_API int composite_signature_sign_prehashed(const HCPABECompositeKey *key,
                                                   const unsigned char *prehash, size_t prehash_len,
                                                   const unsigned char *context, size_t context_len,
                                                   unsigned char **signature, size_t *signature_len);
    LIB_API int composite_signature_verify(int algorithm,
                                           const unsigned char *message, size_t message_len,
                                           const unsigned char *context, size_t context_len,
                                           const unsigned char *signature, size_t signature_len,
                                           const unsigned char *pk, size_t pk_len);
    LIB_API int composite_signature_verify_prehashed(int algorithm,
                                                     const unsigned char *prehash, size_t prehash_len,
                                                     const unsigned char *context, size_t context_len,
                                                     const unsigned char *signature, size_t signature_len,
                                                     const unsigned char *pk, size_t pk_len);

    /* Seven selectors: pure ML-DSA-44/65/87, or four Composite hybrids.
     * Pure ML-DSA signs the original message (FIPS 204 pure mode) and the supplied
     * context. For CMS RFC 9882 sign DER SignedAttrs with an empty context, never
     * a prehash. The composite_* prehashed functions reject pure ML-DSA handles.
     * Handle ownership and limitations are the same as the Composite API above.
     */
    typedef HCPABECompositeKey HCPABESignatureKey;
    LIB_API int digital_signature_generate_keypair(int algorithm,
                                                   unsigned char **pk, size_t *pk_len, HCPABESignatureKey **key);
    LIB_API void digital_signature_key_free(HCPABESignatureKey *key);
    /* Unencrypted SDK expanded-key format, same as profile signing.key.
     * No wrapping key is generated. Protect exported secret bytes yourself.
     * NOT RFC seed/PKCS#8. Free outputs with freeBuffer after wiping secrets. */
    LIB_API int digital_signature_export_key(const HCPABESignatureKey *key,
        unsigned char **encoded, size_t *encoded_len);
    LIB_API int digital_signature_import_key(const unsigned char *encoded, size_t encoded_len,
        HCPABESignatureKey **key);
    LIB_API int digital_signature_key_public(const HCPABESignatureKey *key, int *algorithm,
        unsigned char **pk, size_t *pk_len);
    LIB_API int digital_signature_sign(const HCPABESignatureKey *key,
                                       const unsigned char *message, size_t message_len,
                                       const unsigned char *context, size_t context_len,
                                       unsigned char **signature, size_t *signature_len);
    LIB_API int digital_signature_verify(int algorithm,
                                         const unsigned char *message, size_t message_len,
                                         const unsigned char *context, size_t context_len,
                                         const unsigned char *signature, size_t signature_len,
                                         const unsigned char *pk, size_t pk_len);


#ifdef __cplusplus
}
#endif

#endif
