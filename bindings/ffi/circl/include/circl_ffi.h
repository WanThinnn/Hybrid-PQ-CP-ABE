// SPDX-License-Identifier: Apache-2.0
#ifndef HCPABE_CIRCL_FFI_H
#define HCPABE_CIRCL_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

    typedef struct
    {
        uint8_t *data;
        size_t len;
    } CByteArray;

    void TKN20_FreeByteArray(CByteArray arr);
    int TKN20_Setup(CByteArray *pubKeyOut, CByteArray *mskOut);
    int TKN20_KeyGen(uint8_t *mskBytes, size_t mskLen, char *attrsStr, CByteArray *attrKeyOut);
    int TKN20_Encrypt(uint8_t *pkBytes, size_t pkLen, char *policyStr,
                      uint8_t *msgBytes, size_t msgLen, CByteArray *ctOut);
    int TKN20_Decrypt(uint8_t *akBytes, size_t akLen, uint8_t *ctBytes,
                      size_t ctLen, CByteArray *msgOut);

    int CIRCL_Ed448_PublicKey(const uint8_t *seed57, uint8_t *public57);
    int CIRCL_MLDSA_Key(int parameter, const uint8_t *encoded, size_t length,
                        uint8_t *public_key, size_t public_len, uint8_t *expanded, size_t expanded_len);
    int CIRCL_Ed448_Sign(const uint8_t *seed57, const uint8_t *message,
                         size_t length, uint8_t *signature114);
    int CIRCL_Ed448_Verify(const uint8_t *public57, const uint8_t *message,
                           size_t length, const uint8_t *signature114);

#ifdef __cplusplus
}
#endif

#endif
