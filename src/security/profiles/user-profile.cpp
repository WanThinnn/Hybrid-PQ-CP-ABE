// SPDX-License-Identifier: Apache-2.0
#include "../../crypto/pqc-internal.h"
#include "../keys/signature-key-internal.h"
#include <cryptopp/base64.h>
#include <array>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

struct HCPABEUserProfile
{
    CryptoPP::SecByteBlock abe;
    signature_keys::Key signing{nullptr, digital_signature_key_free};
};

namespace signature_keys
{
    const CryptoPP::SecByteBlock &profile_abe(const HCPABEUserProfile *profile)
    {
        if (!profile)
            throw std::invalid_argument("NULL profile");
        return profile->abe;
    }
    const HCPABESignatureKey *profile_key(const HCPABEUserProfile *profile)
    {
        return profile ? profile->signing.get() : nullptr;
    }
}

namespace
{
    namespace fs = std::filesystem;
    constexpr size_t abe_limit = 1024 * 1024;
    constexpr size_t signing_limit = 16384;
    struct Failure
    {
        int code;
    };
    void require(bool condition, int code = HCPABE_ERR_FILE_NOT_FOUND)
    {
        if (!condition)
            throw Failure{code};
    }
    template <class F>
    int operation(F action)
    {
        try
        {
            action();
            return HCPABE_SUCCESS;
        }
        catch (const Failure &e)
        {
            return e.code;
        }
        catch (const std::bad_alloc &)
        {
            return HCPABE_ERR_MEMORY;
        }
        catch (const std::invalid_argument &)
        {
            return HCPABE_ERR_INVALID_KEY;
        }
        catch (const fs::filesystem_error &)
        {
            return HCPABE_ERR_FILE_NOT_FOUND;
        }
        catch (...)
        {
            return HCPABE_ERR_CRYPTO_FAILED;
        }
    }
    fs::path path(const char *name)
    {
        require(name && *name, HCPABE_ERR_INVALID_PARAM);
        return fs::u8path(name);
    }
#ifdef _WIN32
    struct WinHandle
    {
        HANDLE value;
        ~WinHandle()
        {
            if (value && value != INVALID_HANDLE_VALUE)
                CloseHandle(value);
        }
    };
    struct LocalMemory
    {
        void *value = nullptr;
        ~LocalMemory()
        {
            if (value)
                LocalFree(value);
        }
    };
    void private_directory(const fs::path &dir)
    {
        WinHandle token{nullptr};
        require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value) != 0);
        DWORD length = 0;
        GetTokenInformation(token.value, TokenUser, nullptr, 0, &length);
        require(length != 0);
        std::vector<unsigned char> buffer(length);
        require(GetTokenInformation(token.value, TokenUser, buffer.data(), length, &length) != 0);
        LocalMemory sid;
        require(ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(buffer.data())->User.Sid,
                                       reinterpret_cast<LPWSTR *>(&sid.value)) != 0);
        const std::wstring sddl = L"D:P(A;OICI;FA;;;" + std::wstring(static_cast<LPCWSTR>(sid.value)) + L")";
        LocalMemory descriptor;
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                                     reinterpret_cast<PSECURITY_DESCRIPTOR *>(&descriptor.value), nullptr) != 0);
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor.value, FALSE};
        require(CreateDirectoryW(dir.c_str(), &attributes) != 0);
    }
    void write(const fs::path &file, const unsigned char *data, size_t size)
    {
        WinHandle handle{CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
        require(handle.value != INVALID_HANDLE_VALUE);
        DWORD written = 0;
        require(WriteFile(handle.value, data, static_cast<DWORD>(size), &written, nullptr) && written == size);
        require(FlushFileBuffers(handle.value) != 0);
    }
    CryptoPP::SecByteBlock read(const fs::path &file, size_t limit)
    {
        WinHandle handle{CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                     FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
        require(handle.value != INVALID_HANDLE_VALUE);
        FILE_ATTRIBUTE_TAG_INFO info{};
        require(GetFileInformationByHandleEx(handle.value, FileAttributeTagInfo, &info, sizeof(info)) != 0);
        require(!(info.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)));
        LARGE_INTEGER size{};
        require(GetFileSizeEx(handle.value, &size) && size.QuadPart > 0 && size.QuadPart <= static_cast<LONGLONG>(limit),
                HCPABE_ERR_INVALID_KEY);
        CryptoPP::SecByteBlock result(static_cast<size_t>(size.QuadPart));
        DWORD got = 0;
        require(ReadFile(handle.value, result.data(), static_cast<DWORD>(result.size()), &got, nullptr) && got == result.size());
        return result;
    }
#else
    struct FileDescriptor
    {
        int value;
        ~FileDescriptor()
        {
            if (value >= 0)
                close(value);
        }
    };
    void private_directory(const fs::path &dir) { require(mkdir(dir.c_str(), 0700) == 0); }
    void write(const fs::path &file, const unsigned char *data, size_t size)
    {
        FileDescriptor fd{open(file.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600)};
        require(fd.value >= 0);
        size_t offset = 0;
        while (offset < size)
        {
            auto count = ::write(fd.value, data + offset, size - offset);
            require(count > 0);
            offset += static_cast<size_t>(count);
        }
        require(fsync(fd.value) == 0);
    }
    CryptoPP::SecByteBlock read(const fs::path &file, size_t limit)
    {
        FileDescriptor fd{open(file.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK)};
        require(fd.value >= 0);
        struct stat info{};
        require(fstat(fd.value, &info) == 0 && S_ISREG(info.st_mode));
        require(info.st_size > 0 && static_cast<uint64_t>(info.st_size) <= limit, HCPABE_ERR_INVALID_KEY);
        CryptoPP::SecByteBlock result(static_cast<size_t>(info.st_size));
        size_t offset = 0;
        while (offset < result.size())
        {
            auto count = ::read(fd.value, result.data() + offset, result.size() - offset);
            require(count > 0);
            offset += static_cast<size_t>(count);
        }
        return result;
    }
#endif
    constexpr std::array<const char *, 4> files{{"user.key", "signing.key", "signing-public.key", "profile.meta"}};
    CryptoPP::SecByteBlock encode_abe(const unsigned char *data, size_t size)
    {
        CryptoPP::Base64Encoder encoder(nullptr, false);
        encoder.Put(data, size);
        encoder.MessageEnd();
        CryptoPP::SecByteBlock result(static_cast<size_t>(encoder.MaxRetrievable()));
        encoder.Get(result.data(), result.size());
        return result;
    }
    CryptoPP::SecByteBlock decode_abe(const CryptoPP::SecByteBlock &encoded)
    {
        CryptoPP::Base64Decoder decoder;
        decoder.Put(encoded.data(), encoded.size());
        decoder.MessageEnd();
        const auto size = decoder.MaxRetrievable();
        require(size && size <= abe_limit, HCPABE_ERR_INVALID_KEY);
        CryptoPP::SecByteBlock result(static_cast<size_t>(size));
        decoder.Get(result.data(), result.size());
        return result;
    }
}

extern "C"
{
    int user_profile_create(const char *directory, const unsigned char *abe, size_t abe_size, int algorithm)
    {
        return operation([&]
                         {
            require(abe && abe_size && abe_size <= abe_limit, HCPABE_ERR_INVALID_PARAM);
            const auto dir = path(directory);
            unsigned char *raw = nullptr;
            size_t public_size = 0;
            HCPABESignatureKey *handle = nullptr;
            const int status = digital_signature_generate_keypair(algorithm, &raw, &public_size, &handle);
            signature_keys::Key key(handle, digital_signature_key_free);
            pqc::Bytes public_key(raw, pqc::WipeFree{public_size});
            require(status == HCPABE_SUCCESS, status);
            auto secret = signature_keys::encode(*key);
            auto encoded_abe = encode_abe(abe, abe_size);
            // All failures before this point leave the filesystem untouched.
            private_directory(dir);
            try
            {
                write(dir / files[0], encoded_abe.data(), encoded_abe.size());
                write(dir / files[1], secret.data(), secret.size());
                write(dir / files[2], public_key.get(), public_size);
                unsigned char manifest[9];
                std::memcpy(manifest, "HCPUPR01", 8);
                manifest[8] = static_cast<unsigned char>(algorithm);
                // Completion marker is written last. Load rejects partial profiles.
                write(dir / files[3], manifest, sizeof(manifest));
            }
            catch (...)
            {
                // Only known files in the directory created by THIS call; no recursive deletion.
                std::error_code ignored;
                for (const auto name : files) fs::remove(dir / name, ignored);
                fs::remove(dir, ignored);
                throw;
            } });
    }

    int user_profile_load(const char *directory, HCPABEUserProfile **profile)
    {
        if (!profile)
            return HCPABE_ERR_INVALID_PARAM;
        *profile = nullptr;
        return operation([&]
                         {
            const auto dir = path(directory);
            require(fs::is_directory(fs::symlink_status(dir)));
            auto meta = read(dir / files[3], 9);
            require(meta.size() == 9 && !std::memcmp(meta.data(), "HCPUPR01", 8), HCPABE_ERR_UNSUPPORTED_FORMAT);
            auto secret = read(dir / files[1], signing_limit);
            auto key = signature_keys::decode(secret.data(), secret.size());
            require(signature_keys::algorithm(*key) == meta[8], HCPABE_ERR_INVALID_KEY);
            auto pk = read(dir / files[2], signing_limit);
            const auto &expected = signature_keys::public_key(*key);
            require(pk.size() == expected.size() && !std::memcmp(pk.data(), expected.data(), pk.size()), HCPABE_ERR_INVALID_KEY);
            auto result = std::make_unique<HCPABEUserProfile>();
            result->abe = decode_abe(read(dir / files[0], ((abe_limit + 2) / 3) * 4));
            result->signing = std::move(key);
            *profile = result.release(); });
    }

    void user_profile_free(HCPABEUserProfile *profile) { delete profile; }

    int user_profile_public_key(const HCPABEUserProfile *profile, int *algorithm,
                                unsigned char **pk, size_t *pk_size)
    {
        const bool ok = pqc::output(pk, pk_size);
        if (algorithm)
            *algorithm = -1;
        if (!ok || !algorithm || !profile || reinterpret_cast<void *>(algorithm) == reinterpret_cast<void *>(pk) ||
            reinterpret_cast<void *>(algorithm) == reinterpret_cast<void *>(pk_size))
            return HCPABE_ERR_INVALID_PARAM;
        return operation([&]
                         {
            const auto &value = signature_keys::public_key(*profile->signing);
            auto copy = pqc::allocate(value.size());
            if (!copy) throw std::bad_alloc();
            std::memcpy(copy.get(), value.data(), value.size());
            *algorithm = signature_keys::algorithm(*profile->signing);
            *pk_size = value.size();
            *pk = copy.release(); });
    }

    int user_profile_sign(const HCPABEUserProfile *profile, const unsigned char *msg, size_t msg_size,
                          const unsigned char *context, size_t context_size, unsigned char **sig, size_t *sig_size)
    {
        if (!profile)
        {
            pqc::output(sig, sig_size);
            return HCPABE_ERR_INVALID_PARAM;
        }
        return digital_signature_sign(profile->signing.get(), msg, msg_size, context, context_size, sig, sig_size);
    }

    int user_profile_decrypt(const HCPABEUserProfile *profile, const unsigned char *ct, size_t ct_size,
                             unsigned char **pt, size_t *pt_size)
    {
        if (!profile)
        {
            pqc::output(pt, pt_size);
            return HCPABE_ERR_INVALID_PARAM;
        }
        return operation([&]
                         {
            int status = hybrid_cpabe_decryptBuffer(profile->abe.data(), profile->abe.size(), ct, ct_size, pt, pt_size);
            require(status == HCPABE_SUCCESS, status); });
    }

    int user_profile_decrypt_and_verify(const HCPABEUserProfile *profile,
                                        const unsigned char *server_pk, size_t server_pk_size,
                                        const unsigned char *ct, size_t ct_size, unsigned char **pt, size_t *pt_size)
    {
        if (!profile)
        {
            pqc::output(pt, pt_size);
            return HCPABE_ERR_INVALID_PARAM;
        }
        return operation([&]
                         {
            int status = hybrid_cpabe_decryptBuffer_and_verify(profile->abe.data(), profile->abe.size(),
                server_pk, server_pk_size, ct, ct_size, pt, pt_size);
            require(status == HCPABE_SUCCESS, status); });
    }
}
