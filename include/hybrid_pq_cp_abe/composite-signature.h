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
    /* Default export is unencrypted DER PKCS#8 (same as new profile signing.key).
     * Import auto-detects PKCS#8 and legacy HCPASK01/HCPASK02 SDK keys.
     * Seedless legacy composites remain usable but cannot be exported as standard
     * private keys. Free outputs with freeBuffer after wiping secrets. */
    LIB_API int digital_signature_export_key(const HCPABESignatureKey *key,
                                             unsigned char **encoded, size_t *encoded_len);
    LIB_API int digital_signature_import_key(const unsigned char *encoded, size_t encoded_len,
                                             HCPABESignatureKey **key);
    /* DER PKCS#8 / RFC 5958. encrypted=1 uses PBES2/PBKDF2-HMAC-SHA256/AES-256-CBC.
     * Password is UTF-8 bytes (length may be zero); encrypted=0 requires no password.
     * Import accepts seed/expanded/both ML-DSA (RFC 9881), Composite seed keys
     * (RFC 10073), and PBES2 AES-CBC (128/192/256, SHA1/SHA256 PRF).
     * Composite SDK keys without an original seed cannot be exported as PKCS#8.
     * Outputs contain secrets: wipe before freeBuffer. Default persistence uses DER
     * PKCS#8; legacy private SDK encodings are accepted for migration.
     */
    LIB_API int digital_signature_export_pkcs8(const HCPABESignatureKey *key,
                                               const unsigned char *password, size_t password_len, int encrypted,
                                               unsigned char **encoded, size_t *encoded_len);
    LIB_API int digital_signature_import_pkcs8(const unsigned char *encoded, size_t encoded_len,
                                               const unsigned char *password, size_t password_len, HCPABESignatureKey **key);
    /* DER PFX v3, one identity and up to 16 additional certificates. Export uses a
     * PBES2 shrouded key bag and RFC 9879 PBMAC1: PBKDF2-HMAC-SHA256, HMAC-SHA256,
     * 32-byte key/salt, 600000 iterations. Import also verifies RFC 7292 SHA256/SHA1
     * MACs for compatibility; legacy RC2/3DES encryption remains unsupported.
     * PBMAC1 passwords are UTF-8 without a BOM or appended NUL; empty is supported.
     * Legacy MACs use null-terminated UTF-16BE, including OpenSSL surrogate pairs.
     * Import authenticates before decryption and matches leaf to key. No trust is
     * implied. chain output is DER SEQUENCE OF Certificate in bag order, not a
     * validated path. All byte outputs use freeBuffer; all output slots distinct.
     */
    LIB_API int digital_signature_export_pkcs12(const HCPABESignatureKey *key,
                                                const unsigned char *certificate, size_t certificate_len,
                                                const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                                const unsigned char *password, size_t password_len, unsigned char **encoded, size_t *encoded_len);
    /* Same PBMAC1 profile, with explicit MAC iterations in 1..1000000.
     * This changes only the MAC KDF; private-key PBES2 settings are unchanged. */
    LIB_API int digital_signature_export_pkcs12_with_mac_iterations(const HCPABESignatureKey *key,
                                                                    const unsigned char *certificate, size_t certificate_len,
                                                                    const unsigned char *const *chain, const size_t *chain_lens, size_t chain_count,
                                                                    const unsigned char *password, size_t password_len, uint32_t mac_iterations,
                                                                    unsigned char **encoded, size_t *encoded_len);
    LIB_API int digital_signature_import_pkcs12(const unsigned char *encoded, size_t encoded_len,
                                                const unsigned char *password, size_t password_len, HCPABESignatureKey **key,
                                                unsigned char **certificate, size_t *certificate_len, unsigned char **chain, size_t *chain_len);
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
