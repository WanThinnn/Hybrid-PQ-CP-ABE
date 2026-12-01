// SPDX-License-Identifier: Apache-2.0
#include "signature-workflow-internal.h"
#include "../../crypto/pqc-internal.h"
#include <cstring>
#include <new>

namespace
{
    constexpr size_t user_key_limit = 2 * 1024 * 1024;
    bool user_key_algorithm(int algorithm)
    {
        switch (algorithm)
        {
        case HCPABE_SIGNATURE_MLDSA44_ED25519:
        case HCPABE_SIGNATURE_MLDSA65_ED25519:
        case HCPABE_SIGNATURE_MLDSA87_ED448:
        case HCPABE_SIGNATURE_MLDSA87_ECDSA_P384:
        case HCPABE_SIGNATURE_MLDSA44:
        case HCPABE_SIGNATURE_MLDSA65:
        case HCPABE_SIGNATURE_MLDSA87:
            return true;
        default:
            return false;
        }
    }
    bool user_key_outputs(unsigned char **abe, size_t *abe_len, unsigned char **pk,
                          size_t *pk_len, HCPABESignatureKey **key)
    {
        if (!abe || !abe_len || !pk || !pk_len || !key)
            return false;
        void *slots[] = {abe, abe_len, pk, pk_len, key};
        for (size_t i = 0; i < 5; ++i)
            for (size_t j = i + 1; j < 5; ++j)
                if (slots[i] == slots[j])
                    return false;
        return !*abe && !*abe_len && !*pk && !*pk_len && !*key;
    }
    struct UserKeyOutput
    {
        unsigned char *abe = nullptr, *pk = nullptr;
        size_t abe_len = 0, pk_len = 0;
        HCPABESignatureKey *signer = nullptr;
        ~UserKeyOutput()
        {
            if (abe)
            {
                OQS_MEM_cleanse(abe, abe_len);
                freeBuffer(abe);
            }
            freeBuffer(pk);
            digital_signature_key_free(signer);
        }
        void release(unsigned char **out, size_t *out_len, unsigned char **pub,
                     size_t *pub_len, HCPABESignatureKey **key)
        {
            *out = abe;
            *out_len = abe_len;
            *pub = pk;
            *pub_len = pk_len;
            *key = signer;
            abe = nullptr;
            pk = nullptr;
            signer = nullptr;
        }
    };
}

namespace signature_workflows
{
    // Authority/provisioner path: creates this user's keys, not the agency identity.
    int hybrid_cpabe_genkeyBuffer_with_signing(const unsigned char *msk, size_t msk_len,
                                               const char *attributes, unsigned char **user, size_t *user_len,
                                               unsigned char **pk, size_t *pk_len, HCPABESignatureKey **key,
                                               CPABEScheme scheme, int algorithm)
    {
        if (!user_key_outputs(user, user_len, pk, pk_len, key) || !msk || !msk_len ||
            !attributes || !*attributes || !user_key_algorithm(algorithm))
            return HCPABE_ERR_INVALID_PARAM;
        try
        {
            UserKeyOutput value;
            int status = hybrid_cpabe_genkeyBuffer_with_scheme(msk, msk_len, attributes, &value.abe, &value.abe_len, scheme);
            if (status)
                return status;
            if (!value.abe || !value.abe_len || value.abe_len > user_key_limit)
                return HCPABE_ERR_INVALID_KEY;
            status = digital_signature_generate_keypair(algorithm, &value.pk, &value.pk_len, &value.signer);
            if (status)
                return status;
            value.release(user, user_len, pk, pk_len, key);
            return HCPABE_SUCCESS;
        }
        catch (const std::bad_alloc &)
        {
            return HCPABE_ERR_MEMORY;
        }
        catch (...)
        {
            return HCPABE_ERR_CRYPTO_FAILED;
        }
    }

    // Client path: no authority secrets enter this call. Signer remains client-local.
    int hybrid_cpabe_createUserKeysBuffer_with_signing(const unsigned char *user, size_t user_len,
                                                       unsigned char **copy, size_t *copy_len, unsigned char **pk, size_t *pk_len,
                                                       HCPABESignatureKey **key, int algorithm)
    {
        if (!user_key_outputs(copy, copy_len, pk, pk_len, key) || !user || !user_len ||
            user_len > user_key_limit || !user_key_algorithm(algorithm))
            return HCPABE_ERR_INVALID_PARAM;
        try
        {
            UserKeyOutput value;
            auto bytes = pqc::allocate(user_len);
            if (!bytes)
                return HCPABE_ERR_MEMORY;
            std::memcpy(bytes.get(), user, user_len);
            value.abe = bytes.release();
            value.abe_len = user_len;
            const int status = digital_signature_generate_keypair(algorithm, &value.pk, &value.pk_len, &value.signer);
            if (status)
                return status;
            value.release(copy, copy_len, pk, pk_len, key);
            return HCPABE_SUCCESS;
        }
        catch (const std::bad_alloc &)
        {
            return HCPABE_ERR_MEMORY;
        }
        catch (...)
        {
            return HCPABE_ERR_CRYPTO_FAILED;
        }
    }

}
