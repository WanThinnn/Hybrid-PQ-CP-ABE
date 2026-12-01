// SPDX-License-Identifier: Apache-2.0
#include "../../crypto/pqc-internal.h"
#include "../workflows/signature-workflow-internal.h"
#include "document-adapter.h"
#include <cryptopp/base64.h>
#include <filesystem>
#include <fstream>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace
{
    namespace fs = std::filesystem;
    struct Error
    {
        int code;
    };
    void check(bool ok, int code = HCPABE_ERR_FILE_NOT_FOUND)
    {
        if (!ok)
            throw Error{code};
    }
    void success(int code) { check(code == 0, code); }
    template <class F>
    int run(F action)
    {
        try
        {
            action();
            return 0;
        }
        catch (const Error &e)
        {
            return e.code;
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
    fs::path path(const char *value)
    {
        check(value && *value, HCPABE_ERR_INVALID_PARAM);
        return fs::u8path(value);
    }
    CryptoPP::SecByteBlock read(const char *file, size_t maximum)
    {
        std::ifstream stream(path(file), std::ios::binary | std::ios::ate);
        check(bool(stream));
        const auto length = stream.tellg();
        check(length > 0 && static_cast<uint64_t>(length) <= maximum, HCPABE_ERR_INVALID_PARAM);
        CryptoPP::SecByteBlock bytes(static_cast<size_t>(length));
        stream.seekg(0);
        check(bool(stream.read(reinterpret_cast<char *>(bytes.data()), static_cast<std::streamsize>(bytes.size()))));
        return bytes;
    }
    CryptoPP::SecByteBlock key_file(const char *file)
    {
        auto encoded = read(file, 3 * 1024 * 1024);
        CryptoPP::Base64Decoder decoder;
        decoder.Put(encoded.data(), encoded.size());
        decoder.MessageEnd();
        const auto size = decoder.MaxRetrievable();
        check(size && size <= 2 * 1024 * 1024, HCPABE_ERR_INVALID_KEY);
        CryptoPP::SecByteBlock result(static_cast<size_t>(size));
        decoder.Get(result.data(), result.size());
        return result;
    }
    struct Output
    {
        unsigned char *data = nullptr;
        size_t size = 0;
        ~Output()
        {
            if (data)
                OQS_MEM_secure_free(data, size);
        }
    };
    void write_new(const char *file, const Output &bytes)
    {
        const auto target = path(file);
        bool created = false;
        try
        {
#ifdef _WIN32
            struct Handle
            {
                HANDLE value;
                ~Handle()
                {
                    if (value != INVALID_HANDLE_VALUE)
                        CloseHandle(value);
                }
            };
            Handle handle{CreateFileW(target.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
            check(handle.value != INVALID_HANDLE_VALUE);
            created = true;
            DWORD written = 0;
            check(bytes.size <= MAXDWORD && WriteFile(handle.value, bytes.data, static_cast<DWORD>(bytes.size), &written, nullptr) && written == bytes.size);
            check(FlushFileBuffers(handle.value) != 0);
#else
            struct Descriptor
            {
                int value;
                ~Descriptor()
                {
                    if (value >= 0)
                        close(value);
                }
            };
            Descriptor fd{open(target.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600)};
            check(fd.value >= 0);
            created = true;
            size_t offset = 0;
            while (offset < bytes.size)
            {
                auto count = ::write(fd.value, bytes.data + offset, bytes.size - offset);
                check(count > 0);
                offset += static_cast<size_t>(count);
            }
            check(fsync(fd.value) == 0);
#endif
        }
        catch (...)
        {
            if (created)
            {
                std::error_code ignored;
                fs::remove(target, ignored);
            }
            throw;
        }
    }
    void format(HCPABEDocumentFormat value) { check(document_signatures::find(value) != nullptr, HCPABE_ERR_UNSUPPORTED_FORMAT); }
}

namespace signature_workflows
{
    int hybrid_cpabe_encrypt_and_sign_document_with_params(const char *public_file, const HCPABESignatureKey *key,
                                                           const char *certificate_file, const char *document_file, const char *policy, const char *ciphertext_file,
                                                           HCPABEDocumentFormat document_format, CPABEScheme scheme, int bits)
    {
        return run([&]
                   {format(document_format);auto pk=key_file(public_file);auto cert=read(certificate_file,1024*1024);
            auto document=read(document_file,64*1024*1024);Output result;
            success(signature_workflows::hybrid_cpabe_encryptBuffer_and_sign_document_with_params(document_format,key,cert.data(),cert.size(),nullptr,nullptr,0,
                pk.data(),pk.size(),scheme,bits,document.data(),document.size(),policy,&result.data,&result.size));
            write_new(ciphertext_file,result); });
    }
    int hybrid_cpabe_decrypt_and_verify_document(const char *private_file, const char *certificate_file,
                                                 const char *ciphertext_file, const char *document_file, HCPABEDocumentFormat document_format, size_t index, uint64_t at, int current)
    {
        return run([&]
                   {format(document_format);auto sk=key_file(private_file);auto cert=read(certificate_file,1024*1024);
            auto ct=read(ciphertext_file,65*1024*1024);Output result;
            success(signature_workflows::hybrid_cpabe_decryptBuffer_and_verify_document(document_format,sk.data(),sk.size(),ct.data(),ct.size(),
                cert.data(),cert.size(),index,at,current,&result.data,&result.size));write_new(document_file,result); });
    }
    int hybrid_cpabe_update_signature_document_from_ciphertext(const HCPABESignatureKey *key, const char *certificate_file,
                                                               const char *abe_file, const char *verify_file, const char *ciphertext_file, const char *document_file, HCPABEDocumentFormat document_format)
    {
        return run([&]
                   {format(document_format);auto sk=key_file(abe_file);auto verify=key_file(verify_file);
            auto cert=read(certificate_file,1024*1024);auto ct=read(ciphertext_file,65*1024*1024);Output result;
            success(signature_workflows::hybrid_cpabe_updateBuffer_signature_document_from_ciphertext(document_format,key,cert.data(),cert.size(),sk.data(),sk.size(),
                verify.data(),verify.size(),ct.data(),ct.size(),&result.data,&result.size));write_new(document_file,result); });
    }
}
