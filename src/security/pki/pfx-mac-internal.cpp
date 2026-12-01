// SPDX-License-Identifier: Apache-2.0
#include "pfx-mac-internal.h"
#include <cryptopp/hmac.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>

namespace
{
    using namespace key_der;
    Bytes pbmac1() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 5, 14}); }
    Bytes pbkdf2() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 5, 12}); }
    Bytes hmac_sha256() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 9}); }
    Bytes sha256() { return oid({0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1}); }
    Bytes sha1() { return oid({0x2b, 14, 3, 2, 26}); }
    void null_or_absent(Reader &r)
    {
        if (!r.empty())
            require(r.take(5).size == 0);
        r.end();
    }
    unsigned rounds(View value)
    {
        auto n = number(value);
        require(n >= 1 && n <= 1000000);
        return static_cast<unsigned>(n);
    }
    // RFC 9879: UTF-8 scalar values, no BOM, no appended terminator or normalization.
    void utf8_password(View value, bool reject_bom = true)
    {
        require(value.size <= 1024 && (value.data || !value.size));
        require(!reject_bom || !(value.size >= 3 && value.data[0] == 0xef && value.data[1] == 0xbb && value.data[2] == 0xbf));
        for (size_t i = 0; i < value.size;)
        {
            unsigned c = value.data[i++], needed = 0, minimum = 0;
            if (c < 128)
                continue;
            if (c >= 0xc2 && c <= 0xdf)
            {
                c &= 31;
                needed = 1;
                minimum = 0x80;
            }
            else if (c >= 0xe0 && c <= 0xef)
            {
                c &= 15;
                needed = 2;
                minimum = 0x800;
            }
            else if (c >= 0xf0 && c <= 0xf4)
            {
                c &= 7;
                needed = 3;
                minimum = 0x10000;
            }
            else
            {
                require(false);
            }
            require(needed <= value.size - i);
            while (needed--)
            {
                auto b = value.data[i++];
                require((b & 0xc0) == 0x80);
                c = (c << 6) | (b & 63);
            }
            require(c >= minimum && c <= 0x10ffff && !(c >= 0xd800 && c <= 0xdfff));
        }
    }
    Bytes pbmac1_digest(View safe, View password, View salt, unsigned iterations)
    {
        utf8_password(password);
        CryptoPP::SecByteBlock key(32);
        static const unsigned char empty = 0;
        CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA256>().DeriveKey(key.data(), key.size(), 0,
                                                                  password.data ? password.data : &empty, password.size, salt.data, salt.size, iterations, 0.0);
        Bytes digest(32);
        CryptoPP::HMAC<CryptoPP::SHA256>(key.data(), key.size()).CalculateDigest(digest.data(), safe.data, safe.size);
        return digest;
    }
    Bytes legacy_password_bytes(View utf8)
    {
        utf8_password(utf8, false);
        Bytes result;
        for (size_t i = 0; i < utf8.size;)
        {
            unsigned c = utf8.data[i++], needed = 0;
            if (c >= 0xc2 && c <= 0xdf)
            {
                c &= 31;
                needed = 1;
            }
            else if (c >= 0xe0 && c <= 0xef)
            {
                c &= 15;
                needed = 2;
            }
            else if (c >= 0xf0 && c <= 0xf4)
            {
                c &= 7;
                needed = 3;
            }
            else
                require(c < 128);
            while (needed--)
                c = (c << 6) | (utf8.data[i++] & 63);
            if (c > 0xffff)
            {
                // Match OpenSSL's UTF-16BE conversion for supplementary characters.
                c -= 0x10000;
                const unsigned high = 0xd800 | (c >> 10), low = 0xdc00 | (c & 1023);
                result.push_back(static_cast<unsigned char>(high >> 8));
                result.push_back(static_cast<unsigned char>(high));
                result.push_back(static_cast<unsigned char>(low >> 8));
                result.push_back(static_cast<unsigned char>(low));
            }
            else
            {
                result.push_back(static_cast<unsigned char>(c >> 8));
                result.push_back(static_cast<unsigned char>(c));
            }
        }
        result.push_back(0);
        result.push_back(0);
        return result;
    }
    // Read-only compatibility with RFC 7292 MACs. Never used by create().
    template <class Hash>
    Bytes legacy_digest(View safe, View password, View salt, unsigned iterations)
    {
        auto bmp = legacy_password_bytes(password);
        CryptoPP::SecByteBlock key(Hash::DIGESTSIZE);
        CryptoPP::PKCS12_PBKDF<Hash>().DeriveKey(key.data(), key.size(), 3, bmp.data(), bmp.size(), salt.data, salt.size, iterations, 0.0);
        Bytes digest(Hash::DIGESTSIZE);
        CryptoPP::HMAC<Hash>(key.data(), key.size()).CalculateDigest(digest.data(), safe.data, safe.size);
        return digest;
    }
}
namespace pfx_mac
{
    using namespace key_der;
    key_der::Bytes create(View safe, View password, uint32_t iterations)
    {
        require(iterations >= 1 && iterations <= 1000000);
        Bytes salt(32);
        CryptoPP::AutoSeededRandomPool().GenerateBlock(salt.data(), salt.size());
        auto digest = pbmac1_digest(safe, password, view(salt), iterations);
        auto prf = seq({hmac_sha256(), wrap(5, Bytes{})});
        auto kdf = seq({pbkdf2(), seq({wrap(4, salt), integer(iterations), integer(32), prf})});
        auto algorithm = seq({pbmac1(), seq({kdf, prf})});
        // RFC 9879 requires readers to ignore these outer compatibility parameters.
        return seq({seq({algorithm, wrap(4, digest)}), wrap(4, salt), integer(1)});
    }
    void verify(View safe, View password, View encoded)
    {
        require(encoded.data && encoded.size <= 16 * 1024 * 1024 && safe.data && safe.size <= 16 * 1024 * 1024);
        Reader md(sequence(encoded)), digest_info(md.take(0x30)), algorithm(digest_info.take(0x30));
        auto id = algorithm.take(6);
        const bool modern = is_oid(id, pbmac1());
        Bytes actual;
        if (modern)
        {
            Reader params(algorithm.take(0x30));
            algorithm.end();
            Reader kdf(params.take(0x30));
            require(is_oid(kdf.take(6), pbkdf2()));
            Reader derivation(kdf.take(0x30));
            kdf.end();
            auto salt = derivation.take(4);
            require(salt.size >= 8 && salt.size <= 64);
            const auto iterations = rounds(derivation.take(2));
            require(number(derivation.take(2)) == 32); // keyLength is mandatory, not inferred.
            Reader prf(derivation.take(0x30));
            derivation.end();
            require(is_oid(prf.take(6), hmac_sha256()));
            null_or_absent(prf);
            Reader message_auth(params.take(0x30));
            params.end();
            require(is_oid(message_auth.take(6), hmac_sha256()));
            null_or_absent(message_auth);
            actual = pbmac1_digest(safe, password, salt, iterations);
        }
        else
        {
            const bool use_sha256 = is_oid(id, sha256());
            require(use_sha256 || is_oid(id, sha1()));
            null_or_absent(algorithm);
            // Legacy derivation uses the outer fields after parsing DigestInfo below.
        }
        auto expected = digest_info.take(4);
        digest_info.end();
        const auto outer_salt = md.take(4);
        unsigned iterations = 1;
        if (!md.empty())
        {
            auto outer_iterations = md.take(2);
            if (!modern)
                iterations = rounds(outer_iterations);
        }
        md.end();
        if (!modern)
        {
            require(outer_salt.size >= 8 && outer_salt.size <= 64);
            actual = is_oid(id, sha256()) ? legacy_digest<CryptoPP::SHA256>(safe, password, outer_salt, iterations) : legacy_digest<CryptoPP::SHA1>(safe, password, outer_salt, iterations);
        }
        require(expected.size == actual.size() && CryptoPP::VerifyBufsEqual(expected.data, actual.data(), actual.size()));
    }
}
