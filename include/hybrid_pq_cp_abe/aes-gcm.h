// SPDX-License-Identifier: Apache-2.0
#ifndef HCPABE_AES_GCM_H
#define HCPABE_AES_GCM_H

#include "api.h"
#include "crypto-params.h"

#ifdef __cplusplus
extern "C"
{
#endif

        /* Raw key bytes. Validate parameter sets and exact lengths.
         * Output locations must be distinct and start NULL/0. On failure they
         * remain NULL/0. Release successful byte outputs with freeBuffer. */
        LIB_API int aes_gcm_generate_key(int key_size_bits, unsigned char **key, size_t *key_len);
        LIB_API int aes_gcm_encrypt(
            const unsigned char *key, size_t key_len,
            const unsigned char *iv, size_t iv_len,
            const unsigned char *plaintext, size_t pt_len,
            const unsigned char *aad, size_t aad_len,
            unsigned char **ciphertext, size_t *ct_len);
        LIB_API int aes_gcm_decrypt(
            const unsigned char *key, size_t key_len,
            const unsigned char *iv, size_t iv_len,
            const unsigned char *ciphertext, size_t ct_len,
            const unsigned char *aad, size_t aad_len,
            unsigned char **plaintext, size_t *pt_len);

#ifdef __cplusplus
}
#endif

#endif
