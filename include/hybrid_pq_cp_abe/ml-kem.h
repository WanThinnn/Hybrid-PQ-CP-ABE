// SPDX-License-Identifier: Apache-2.0
#ifndef HCPABE_ML_KEM_H
#define HCPABE_ML_KEM_H

#include "api.h"
#include "crypto-params.h"

#ifdef __cplusplus
extern "C"
{
#endif

    /* ML-KEM implicit rejection: modified ciphertext of the correct length
     * may decapsulate successfully with a different secret. Authenticate payloads. */
    /* Raw key bytes. Validate parameter sets and exact lengths.
     * Output locations must be distinct and start NULL/0. On failure they
     * remain NULL/0. Release successful byte outputs with freeBuffer. */
    LIB_API int ml_kem_get_sizes(int parameter_set, size_t *pk_len, size_t *sk_len, size_t *ct_len, size_t *ss_len);
    LIB_API int ml_kem_generate_keypair(int parameter_set, unsigned char **pk, size_t *pk_len, unsigned char **sk, size_t *sk_len);
    LIB_API int ml_kem_encapsulate(int parameter_set, const unsigned char *pk, size_t pk_len, unsigned char **ct, size_t *ct_len, unsigned char **ss, size_t *ss_len);
    LIB_API int ml_kem_decapsulate(int parameter_set, const unsigned char *sk, size_t sk_len, const unsigned char *ct, size_t ct_len, unsigned char **ss, size_t *ss_len);

#ifdef __cplusplus
}
#endif

#endif
