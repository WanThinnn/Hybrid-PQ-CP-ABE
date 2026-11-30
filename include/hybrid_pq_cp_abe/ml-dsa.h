// SPDX-License-Identifier: Apache-2.0
#ifndef HCPABE_ML_DSA_H
#define HCPABE_ML_DSA_H

#include "api.h"
#include "crypto-params.h"

#ifdef __cplusplus
extern "C"
{
#endif

    /* Raw key bytes. Validate parameter sets and exact lengths.
     * Output locations must be distinct and start NULL/0. On failure they
     * remain NULL/0. Release successful byte outputs with freeBuffer. */
    LIB_API int ml_dsa_87_generate_keypair(unsigned char **pk, size_t *pk_len, unsigned char **sk, size_t *sk_len);
    LIB_API int ml_dsa_87_sign(const unsigned char *msg, size_t msg_len, const unsigned char *sk, unsigned char **sig, size_t *sig_len);
    LIB_API int ml_dsa_87_verify(const unsigned char *msg, size_t msg_len, const unsigned char *sig, size_t sig_len, const unsigned char *pk);
    LIB_API int ml_dsa_get_sizes(int parameter_set, size_t *pk_len, size_t *sk_len, size_t *sig_len);
    LIB_API int ml_dsa_generate_keypair(int parameter_set, unsigned char **pk, size_t *pk_len, unsigned char **sk, size_t *sk_len);
    LIB_API int ml_dsa_sign(int parameter_set, const unsigned char *msg, size_t msg_len, const unsigned char *sk, size_t sk_len, unsigned char **sig, size_t *sig_len);
    LIB_API int ml_dsa_verify(int parameter_set, const unsigned char *msg, size_t msg_len, const unsigned char *sig, size_t sig_len, const unsigned char *pk, size_t pk_len);

#ifdef __cplusplus
}
#endif

#endif
