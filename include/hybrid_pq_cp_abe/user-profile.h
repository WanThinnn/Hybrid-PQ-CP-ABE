// SPDX-License-Identifier: Apache-2.0
#ifndef HCPABE_USER_PROFILE_H
#define HCPABE_USER_PROFILE_H
#include "api.h"
#include "crypto-params.h"

#ifdef __cplusplus
extern "C"
{
#endif
    typedef struct HCPABEUserProfile HCPABEUserProfile;

    /* Create a NEW private directory; never overwrite an existing path.
     * abe_user_key is exactly the buffer produced by genkeyBuffer, not an ABE
     * master key. user.key uses the existing Base64 file encoding (the buffer is
     * unchanged after decoding), and the SDK generates a NEW
     * independent user signing keypair (all seven signature selectors supported).
     * Server setup keys are not inputs. Paths are UTF-8.
     * No wrapping key/password is introduced. Secret files are unencrypted;
     * protect/backup the profile as credentials. OS permissions restrict access.
     * A certificate must be obtained separately; key creation proves no identity.
     */
    LIB_API int user_profile_create(const char *directory,
                                    const unsigned char *abe_user_key, size_t abe_user_key_len,
                                    int signature_algorithm);
    /* Load once, copy keys into owned memory, and check signing keypair integrity.
     * Does not validate ABE attributes or bind the keys to a certified identity.
     * Free once; never use a freed handle or free during another call.
     */
    LIB_API int user_profile_load(const char *directory, HCPABEUserProfile **profile);
    LIB_API void user_profile_free(HCPABEUserProfile *profile);
    /* Byte outputs use freeBuffer and are NULL/0 on failure. Output locations
     * must be distinct and not alias inputs. Inputs remain alive during calls. */
    LIB_API int user_profile_public_key(const HCPABEUserProfile *profile, int *algorithm,
                                        unsigned char **public_key, size_t *public_key_len);
    LIB_API int user_profile_sign(const HCPABEUserProfile *profile,
                                  const unsigned char *message, size_t message_len,
                                  const unsigned char *context, size_t context_len,
                                  unsigned char **signature, size_t *signature_len);
    /* Same envelope semantics as hybrid_cpabe_decryptBuffer; does NOT verify a
     * signature or remove an existing signed payload. No PDF embedding yet. */
    LIB_API int user_profile_decrypt(const HCPABEUserProfile *profile,
                                     const unsigned char *ciphertext, size_t ciphertext_len,
                                     unsigned char **plaintext, size_t *plaintext_len);
    /* Existing ABE payload verification with a separately supplied SERVER public
     * key (same encoded bytes as decryptBuffer_and_verify), not the user's key. */
    LIB_API int user_profile_decrypt_and_verify(const HCPABEUserProfile *profile,
                                                const unsigned char *server_public_key, size_t server_public_key_len,
                                                const unsigned char *ciphertext, size_t ciphertext_len,
                                                unsigned char **plaintext, size_t *plaintext_len);
#ifdef __cplusplus
}
#endif
#endif
