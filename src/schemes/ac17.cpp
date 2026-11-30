// SPDX-License-Identifier: Apache-2.0
// AC17 CP-ABE adapter for the SDK-owned buffer ABI.
#include "hybrid_pq_cp_abe/cpabe-scheme.h"
#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"
#include "hybrid_pq_cp_abe/common-utils.h"
#include "rabe/rabe_ffi.h"
#include <cstdlib>
#include <cstring>
#include <new>
#include <sstream>
#include <string>
#include <vector>

namespace
{
    struct BridgeBuffer
    {
        hcpabe_rabe_buffer value{};
        ~BridgeBuffer() { hcpabe_rabe_buffer_free(&value); }
    };
    struct SdkBuffer
    {
        unsigned char *data = nullptr;
        size_t size = 0;
        ~SdkBuffer()
        {
            if (data)
            {
                secureWipe(data, size);
                freeBuffer(data);
            }
        }
    };
    struct SecretText
    {
        std::string value;
        ~SecretText()
        {
            if (!value.empty())
                secureWipe(value.data(), value.size());
        }
    };
    bool output(unsigned char **data, size_t *size)
    {
        if (data)
            *data = nullptr;
        if (size)
            *size = 0;
        return data && size;
    }
    int bridge_error(int status)
    {
        switch (status)
        {
        case HCPABE_RABE_OK:
            return HCPABE_SUCCESS;
        case HCPABE_RABE_INVALID_INPUT:
        case HCPABE_RABE_LIMIT:
            return HCPABE_ERR_INVALID_PARAM;
        case HCPABE_RABE_INVALID_KEY:
            return HCPABE_ERR_INVALID_KEY;
        default:
            return HCPABE_ERR_CRYPTO_FAILED;
        }
    }
    int copy_result(const hcpabe_rabe_buffer &value, unsigned char **data, size_t *size)
    {
        auto result = static_cast<unsigned char *>(std::malloc(value.len ? value.len : 1));
        if (!result)
            return HCPABE_ERR_MEMORY;
        if (value.len)
            std::memcpy(result, value.data, value.len);
        *data = result;
        *size = value.len;
        return HCPABE_SUCCESS;
    }
    // Normalize policy to JSON format for rabe AC17
    static std::string ensureJsonString(const std::string &input)
    {
        std::string lowerInput = toLowerCase(input);
        std::istringstream iss(lowerInput);
        std::string token;
        std::vector<std::string> tokens;
        std::string output;
        while (iss >> token)
        {
            size_t start = 0, end = 0;
            while (end < token.size())
            {
                if (token[end] == '(' || token[end] == ')')
                {
                    if (start != end)
                    {
                        tokens.push_back("\"" + token.substr(start, end - start) + "\"");
                    }
                    tokens.push_back(std::string(1, token[end]));
                    start = end + 1;
                }
                end++;
            }
            if (start != end)
            {
                tokens.push_back("\"" + token.substr(start, end - start) + "\"");
            }
        }
        for (const auto &t : tokens)
        {
            output += t + " ";
        }
        if (!output.empty() && output.back() == ' ')
        {
            output.pop_back();
        }
        return output;
    }

    bool save_key(const std::string &path, const SdkBuffer &key)
    {
        SecretText text;
        text.value.assign(reinterpret_cast<const char *>(key.data), key.size);
        return SaveFile(path, text.value.c_str(), HybridCPABE::DEFAULT_KEY_FORMAT);
    }
    int load_key(const char *path, unsigned char **data, size_t *size)
    {
        if (!output(data, size) || !path)
            return HCPABE_ERR_INVALID_PARAM;
        try
        {
            SecretText text;
            if (!LoadFile(path, text.value, HybridCPABE::DEFAULT_KEY_FORMAT))
                return HCPABE_ERR_FILE_NOT_FOUND;
            const hcpabe_rabe_buffer view{reinterpret_cast<unsigned char *>(text.value.data()), text.value.size()};
            return copy_result(view, data, size);
        }
        catch (const std::bad_alloc &)
        {
            return HCPABE_ERR_MEMORY;
        }
        catch (...)
        {
            return HCPABE_ERR_FILE_NOT_FOUND;
        }
    }
}

int ac17_setupBuffer(unsigned char **pk, size_t *pk_len, unsigned char **msk, size_t *msk_len)
{
    const bool public_ok = output(pk, pk_len), master_ok = output(msk, msk_len);
    if (!public_ok || !master_ok || pk == msk || pk_len == msk_len)
        return HCPABE_ERR_INVALID_PARAM;
    try
    {
        BridgeBuffer public_key, master_key;
        const int status = hcpabe_rabe_ac17_setup(&public_key.value, &master_key.value);
        if (status)
            return bridge_error(status);
        SdkBuffer public_copy, master_copy;
        int result = copy_result(public_key.value, &public_copy.data, &public_copy.size);
        if (result)
            return result;
        result = copy_result(master_key.value, &master_copy.data, &master_copy.size);
        if (result)
            return result;
        *pk = public_copy.data;
        *pk_len = public_copy.size;
        public_copy.data = nullptr;
        *msk = master_copy.data;
        *msk_len = master_copy.size;
        master_copy.data = nullptr;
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
int ac17_setup(const char *path)
{
    if (!path)
        return HCPABE_ERR_INVALID_PARAM;
    try
    {
        SdkBuffer public_key, master_key;
        const int status = ac17_setupBuffer(&public_key.data, &public_key.size, &master_key.data, &master_key.size);
        if (status)
            return status;
        const std::string prefix(path);
        std::string pk_path, msk_path;
        struct stat info;
        if ((!prefix.empty() && stat(path, &info) == 0 && (info.st_mode & S_IFDIR)) ||
            prefix.empty() || prefix.back() == '/' || prefix.back() == '\\')
        {
            const std::string directory = !prefix.empty() && prefix.back() != '/' && prefix.back() != '\\' ? prefix + "/" : prefix;
            pk_path = directory + "cpabe_pk.key";
            msk_path = directory + "cpabe_msk.key";
        }
        else
        {
            pk_path = prefix + "_pk.key";
            msk_path = prefix + "_msk.key";
        }
        if (!save_key(msk_path, master_key) || !save_key(pk_path, public_key))
            return HCPABE_ERR_FILE_NOT_FOUND;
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
int ac17_genkeyBuffer(const unsigned char *msk, size_t msk_len, const char *attributes,
                      unsigned char **sk, size_t *sk_len)
{
    if (!output(sk, sk_len) || !msk || !attributes)
        return HCPABE_ERR_INVALID_PARAM;
    try
    {
        const std::string normalized = toLowerCase(attributes);
        BridgeBuffer secret;
        const int status = hcpabe_rabe_ac17_keygen(msk, msk_len,
                                                   reinterpret_cast<const unsigned char *>(normalized.data()), normalized.size(), &secret.value);
        return status ? bridge_error(status) : copy_result(secret.value, sk, sk_len);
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
int ac17_genkey(const char *msk_path, const char *attributes, const char *sk_path)
{
    if (!msk_path || !attributes || !sk_path)
        return HCPABE_ERR_INVALID_PARAM;
    try
    {
        SdkBuffer master, secret;
        int status = load_key(msk_path, &master.data, &master.size);
        if (status)
            return status;
        status = ac17_genkeyBuffer(master.data, master.size, attributes, &secret.data, &secret.size);
        if (status)
            return status;
        return save_key(sk_path, secret) ? HCPABE_SUCCESS : HCPABE_ERR_FILE_NOT_FOUND;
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
int ac17_encapsulate_key(const unsigned char *pk, size_t pk_len, const char *policy,
                         const unsigned char *message, size_t message_len,
                         unsigned char **ciphertext, size_t *ciphertext_len)
{
    if (!output(ciphertext, ciphertext_len) || !pk || !policy || (!message && message_len))
        return HCPABE_ERR_INVALID_PARAM;
    try
    {
        const std::string normalized = ensureJsonString(policy);
        BridgeBuffer encrypted;
        const int status = hcpabe_rabe_ac17_encrypt(pk, pk_len,
                                                    reinterpret_cast<const unsigned char *>(normalized.data()), normalized.size(),
                                                    message, message_len, &encrypted.value);
        return status ? bridge_error(status) : copy_result(encrypted.value, ciphertext, ciphertext_len);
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
int ac17_decapsulate_key(const unsigned char *sk, size_t sk_len, const unsigned char *ct,
                         size_t ct_len, unsigned char **message, size_t *message_len)
{
    if (!output(message, message_len) || !sk || !ct)
        return HCPABE_ERR_INVALID_PARAM;
    try
    {
        BridgeBuffer plaintext;
        const int status = hcpabe_rabe_ac17_decrypt(sk, sk_len, ct, ct_len, &plaintext.value);
        // Preserve the existing SDK policy/authentication failure behavior.
        if (status == HCPABE_RABE_CRYPTO_ERROR)
            return HCPABE_ERR_POLICY_MISMATCH;
        return status ? bridge_error(status) : copy_result(plaintext.value, message, message_len);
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
int ac17_load_pk(const char *path, unsigned char **data, size_t *size) { return load_key(path, data, size); }
int ac17_load_sk(const char *path, unsigned char **data, size_t *size) { return load_key(path, data, size); }
