// SPDX-License-Identifier: Apache-2.0
#include "../../crypto/pqc-internal.h"
#include "circl_ffi.h"
#include "signature-key-internal.h"
#include "../pki/der-internal.h"
#include <cryptopp/dsa.h>
#include <cryptopp/eccrypto.h>
#include <cryptopp/oids.h>
#include <cryptopp/osrng.h>
#include <cryptopp/sha.h>
#include <cryptopp/shake.h>
#include <cryptopp/xed25519.h>
#include <cstring>
#include <new>
#include <stdexcept>
#include <vector>

using Ecdsa = CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA384>;

// OQS signing uses expanded keys; retain seeds for standard private-key exchange.
struct HCPABECompositeKey
{
    int algorithm;
    pqc::Bytes mldsa;
    std::vector<unsigned char> public_key;
    std::unique_ptr<CryptoPP::ed25519Signer> ed25519;
    CryptoPP::SecByteBlock ed448_seed;
    CryptoPP::SecByteBlock mldsa_seed;
    std::unique_ptr<Ecdsa::PrivateKey> ecdsa;
    HCPABECompositeKey(int id, pqc::Bytes secret) : algorithm(id), mldsa(std::move(secret)) {}
};

namespace
{
    enum class Traditional
    {
        None,
        Ed25519,
        Ed448,
        EcdsaP384
    };
    struct Algorithm
    {
        int parameter;
        Traditional traditional;
        const char *label;
        size_t public_size;
        size_t signature_max;
    };
    const Algorithm *algorithm_info(int id)
    {
        static const Algorithm algorithms[] = {
            {44, Traditional::Ed25519, "COMPSIG-MLDSA44-Ed25519-SHA512", 32, 64},
            {65, Traditional::Ed25519, "COMPSIG-MLDSA65-Ed25519-SHA512", 32, 64},
            {87, Traditional::Ed448, "COMPSIG-MLDSA87-Ed448-SHAKE256", 57, 114},
            {87, Traditional::EcdsaP384, "COMPSIG-MLDSA87-ECDSA-P384-SHA512", 97, 104},
            {44, Traditional::None, nullptr, 0, 0},
            {65, Traditional::None, nullptr, 0, 0},
            {87, Traditional::None, nullptr, 0, 0}};
        if (id >= 0 && id <= 3)
            return &algorithms[id];
        switch (id)
        {
        case 44:
            return &algorithms[4];
        case 65:
            return &algorithms[5];
        case 87:
            return &algorithms[6];
        default:
            return nullptr;
        }
    }
    bool composite(int id) { return id >= 0 && id <= 3; }
    bool valid_context(const unsigned char *context, size_t length)
    {
        return length <= 255 && (context || !length);
    }
    void digest(int id, const unsigned char *message, size_t length, unsigned char out[64])
    {
        const unsigned char empty = 0;
        if (id == 2)
            CryptoPP::SHAKE256(64).CalculateDigest(out, message ? message : &empty, length);
        else
            CryptoPP::SHA512().CalculateDigest(out, message ? message : &empty, length);
    }
    std::vector<unsigned char> representative(const Algorithm &info, const unsigned char *hash,
                                              const unsigned char *context, size_t length)
    {
        static const char prefix[] = "CompositeAlgorithmSignatures2025";
        std::vector<unsigned char> result;
        result.reserve(sizeof(prefix) - 1 + std::strlen(info.label) + 1 + length + 64);
        result.insert(result.end(), prefix, prefix + sizeof(prefix) - 1);
        result.insert(result.end(), info.label, info.label + std::strlen(info.label));
        result.push_back(static_cast<unsigned char>(length));
        if (length)
            result.insert(result.end(), context, context + length);
        result.insert(result.end(), hash, hash + 64);
        return result;
    }
    bool traditional_verify(const Algorithm &info, const unsigned char *pk,
                            const std::vector<unsigned char> &message,
                            const unsigned char *signature, size_t length)
    {
        if (info.traditional == Traditional::Ed25519)
            return length == 64 && CryptoPP::ed25519Verifier(pk).VerifyMessage(
                                       message.data(), message.size(), signature, length);
        if (info.traditional == Traditional::Ed448)
            return length == 114 && CIRCL_Ed448_Verify(pk, message.data(), message.size(), signature) == 0;
        if (info.traditional != Traditional::EcdsaP384 || length < 8 || length > 104 || pk[0] != 4)
            return false;
        // Canonical DER Ecdsa-Sig-Value is required, rather than Crypto++ P1363.
        try
        {
            unsigned char p1363[96], canonical[104];
            if (CryptoPP::DSAConvertSignatureFormat(p1363, sizeof(p1363), CryptoPP::DSA_P1363,
                                                    signature, length, CryptoPP::DSA_DER) != sizeof(p1363))
                return false;
            const size_t encoded = CryptoPP::DSAConvertSignatureFormat(canonical, sizeof(canonical),
                                                                       CryptoPP::DSA_DER, p1363, sizeof(p1363), CryptoPP::DSA_P1363);
            if (encoded != length || std::memcmp(canonical, signature, length))
                return false;
            CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP> params(CryptoPP::ASN1::secp384r1());
            CryptoPP::ECP::Point point;
            if (!params.GetCurve().DecodePoint(point, pk, 97) || !params.ValidateElement(2, point, nullptr))
                return false;
            Ecdsa::PublicKey key;
            key.Initialize(params, point);
            return Ecdsa::Verifier(key).VerifyMessage(message.data(), message.size(), p1363, sizeof(p1363));
        }
        catch (const CryptoPP::Exception &)
        {
            return false;
        }
    }
}

namespace signature_keys
{
    const std::vector<unsigned char> &public_key(const HCPABESignatureKey &key) { return key.public_key; }
    int algorithm(const HCPABESignatureKey &key) { return key.algorithm; }

    CryptoPP::SecByteBlock pkcs8_encode(const HCPABESignatureKey &key)
    {
        using namespace key_der;
        const auto info = algorithm_info(key.algorithm);
        require(info != nullptr);
        auto sig = pqc::signature(info->parameter);
        require(bool(sig));
        Bytes secret;
        if (info->traditional == Traditional::None)
        {
            secret = key.mldsa_seed.size() ? wrap(0x80, View{key.mldsa_seed.data(), 32}) : wrap(4, View{key.mldsa.get(), sig->length_secret_key});
        }
        else
        {
            // RFC 10073 requires the original seed; never relabel expanded keys.
            if (key.mldsa_seed.size() != 32)
                throw std::domain_error("legacy composite key has no ML-DSA seed");
            secret.assign(key.mldsa_seed.begin(), key.mldsa_seed.end());
            if (info->traditional == Traditional::Ed25519)
            {
                const auto &ed = static_cast<const CryptoPP::ed25519PrivateKey &>(key.ed25519->GetPrivateKey());
                secret.insert(secret.end(), ed.GetPrivateKeyBytePtr(), ed.GetPrivateKeyBytePtr() + 32);
            }
            else if (info->traditional == Traditional::Ed448)
                secret.insert(secret.end(), key.ed448_seed.begin(), key.ed448_seed.end());
            else
            {
                CryptoPP::SecByteBlock scalar(48);
                key.ecdsa->GetPrivateExponent().Encode(scalar.data(), scalar.size());
                auto ec = seq({integer(1), wrap(4, View{scalar.data(), scalar.size()}),
                               wrap(0xa0, oid({0x2b, 0x81, 4, 0, 34}))});
                secret.insert(secret.end(), ec.begin(), ec.end());
            }
        }
        auto encoded = seq({integer(0), signature_identifier(key.algorithm), wrap(4, secret)});
        return CryptoPP::SecByteBlock(encoded.data(), encoded.size());
    }

    Key pkcs8_decode(const unsigned char *data, size_t size)
    {
        using namespace key_der;
        require(data && size && size <= 16384);
        Reader outer(sequence({data, size}));
        const auto version = number(outer.take(2));
        require(version <= 1);
        auto alg_node = outer.next();
        require(alg_node.tag == 0x30);
        const int id = signature_algorithm(alg_node.encoded);
        const auto info = algorithm_info(id);
        auto sig = pqc::signature(info->parameter);
        require(bool(sig));
        View private_key = outer.take(4), expected_public{};
        if (!outer.empty() && outer.peek() == 0xa0)
        {
            // Attributes are outside the supported interchange profile.
            require(outer.take(0xa0).size == 0);
        }
        if (!outer.empty())
        {
            expected_public = outer.take(0x81);
            require(version == 1 && expected_public.size > 1 && *expected_public.data == 0);
            ++expected_public.data;
            --expected_public.size;
        }
        outer.end();
        require((version == 1) == (expected_public.size != 0));
        View mldsa{}, traditional{}, retained_seed{}, both_expanded{};
        Bytes scalar;
        if (info->traditional == Traditional::None)
        {
            Reader choice(private_key);
            auto node = choice.next();
            choice.end();
            if (node.tag == 0x80)
            {
                require(node.value.size == 32);
                mldsa = retained_seed = node.value;
            }
            else if (node.tag == 4)
            {
                require(node.value.size == sig->length_secret_key);
                mldsa = node.value;
            }
            else
            {
                require(node.tag == 0x30);
                Reader both(node.value);
                mldsa = retained_seed = both.take(4);
                require(mldsa.size == 32);
                both_expanded = both.take(4);
                both.end();
                require(both_expanded.size == sig->length_secret_key);
            }
        }
        else
        {
            require(private_key.size > 32);
            mldsa = retained_seed = {private_key.data, 32};
            traditional = {private_key.data + 32, private_key.size - 32};
            if (info->traditional == Traditional::EcdsaP384)
            {
                Reader ec(sequence(traditional));
                require(number(ec.take(2)) == 1);
                auto raw = ec.take(4);
                require(raw.size == 48);
                scalar = raw.bytes();
                auto curve = ec.take(0xa0);
                ec.end();
                auto curve_oid = oid({0x2b, 0x81, 4, 0, 34});
                require(equal(curve, view(curve_oid)));
                traditional = view(scalar);
            }
            else
                require(traditional.size == (info->traditional == Traditional::Ed448 ? 57 : 32));
        }
        const size_t trad_size = traditional.size;
        CryptoPP::SecByteBlock encoded(9 + sig->length_public_key + info->public_size + sig->length_secret_key + trad_size + (retained_seed.size ? 32 : 0));
        std::memcpy(encoded.data(), retained_seed.size ? "HCPASK02" : "HCPASK01", 8);
        encoded[8] = static_cast<unsigned char>(id);
        auto pk = encoded.data() + 9;
        auto sk = pk + sig->length_public_key + info->public_size;
        require(CIRCL_MLDSA_Key(info->parameter, mldsa.data, mldsa.size, pk, sig->length_public_key, sk, sig->length_secret_key) == 0);
        if (both_expanded.size)
            require(CryptoPP::VerifyBufsEqual(sk, both_expanded.data, both_expanded.size));
        if (trad_size)
            std::memcpy(sk + sig->length_secret_key, traditional.data, trad_size);
        if (retained_seed.size)
            std::memcpy(sk + sig->length_secret_key + trad_size, retained_seed.data, 32);
        auto trad_pk = pk + sig->length_public_key;
        if (info->traditional == Traditional::Ed25519)
        {
            CryptoPP::ed25519Signer signer(traditional.data);
            const auto &ed = static_cast<const CryptoPP::ed25519PrivateKey &>(signer.GetPrivateKey());
            std::memcpy(trad_pk, ed.GetPublicKeyBytePtr(), 32);
        }
        else if (info->traditional == Traditional::Ed448)
            require(CIRCL_Ed448_PublicKey(traditional.data, trad_pk) == 0);
        else if (info->traditional == Traditional::EcdsaP384)
        {
            CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP> params(CryptoPP::ASN1::secp384r1());
            CryptoPP::Integer d(traditional.data, traditional.size);
            require(d > CryptoPP::Integer::Zero() && d < params.GetSubgroupOrder());
            Ecdsa::PrivateKey ec;
            ec.Initialize(params, d);
            Ecdsa::PublicKey pub;
            ec.MakePublicKey(pub);
            params.GetCurve().EncodePoint(trad_pk, pub.GetPublicElement(), false);
        }
        if (expected_public.size)
            require(equal(expected_public, {pk, sig->length_public_key + info->public_size}));
        return decode(encoded.data(), encoded.size());
    }

    CryptoPP::SecByteBlock encode(const HCPABESignatureKey &key)
    {
        // New persisted keys are standard DER. Preserve old seedless composite
        // profiles internally, since their RFC private key cannot be reconstructed.
        if (key.mldsa_seed.size() || !composite(key.algorithm))
            return pkcs8_encode(key);
        const auto info = algorithm_info(key.algorithm);
        auto sig = info ? pqc::signature(info->parameter) : pqc::signature(0);
        if (!sig || key.public_key.size() != sig->length_public_key + info->public_size)
            throw std::invalid_argument("invalid signature key");
        const size_t traditional_size = info->traditional == Traditional::Ed25519 ? 32 : info->traditional == Traditional::Ed448   ? 57
                                                                                     : info->traditional == Traditional::EcdsaP384 ? 48
                                                                                                                                   : 0;
        CryptoPP::SecByteBlock result(9 + key.public_key.size() + sig->length_secret_key + traditional_size + key.mldsa_seed.size());
        std::memcpy(result.data(), key.mldsa_seed.size() ? "HCPASK02" : "HCPASK01", 8);
        result[8] = static_cast<unsigned char>(key.algorithm);
        auto out = result.data() + 9;
        std::memcpy(out, key.public_key.data(), key.public_key.size());
        out += key.public_key.size();
        std::memcpy(out, key.mldsa.get(), sig->length_secret_key);
        out += sig->length_secret_key;
        if (info->traditional == Traditional::Ed25519)
        {
            const auto &ed = static_cast<const CryptoPP::ed25519PrivateKey &>(key.ed25519->GetPrivateKey());
            std::memcpy(out, ed.GetPrivateKeyBytePtr(), 32);
        }
        else if (info->traditional == Traditional::Ed448)
            std::memcpy(out, key.ed448_seed.data(), 57);
        else if (info->traditional == Traditional::EcdsaP384)
            key.ecdsa->GetPrivateExponent().Encode(out, 48);
        if (key.mldsa_seed.size())
            std::memcpy(out + traditional_size, key.mldsa_seed.data(), 32);
        return result;
    }

    Key decode(const unsigned char *data, size_t size)
    {
        if (data && size && data[0] == 0x30)
            return pkcs8_decode(data, size);
        if (!data || size < 9 || (std::memcmp(data, "HCPASK01", 8) && std::memcmp(data, "HCPASK02", 8)))
            throw std::invalid_argument("unknown SDK signature key format");
        const bool seeded = data[7] == '2';
        const int id = data[8];
        const auto info = algorithm_info(id);
        if (!info)
            throw std::invalid_argument("unknown signature algorithm");
        auto sig = pqc::signature(info->parameter);
        if (!sig)
            throw std::runtime_error("signature backend unavailable");
        const size_t traditional_size = info->traditional == Traditional::Ed25519 ? 32 : info->traditional == Traditional::Ed448   ? 57
                                                                                     : info->traditional == Traditional::EcdsaP384 ? 48
                                                                                                                                   : 0;
        const size_t public_size = sig->length_public_key + info->public_size;
        if (size != 9 + public_size + sig->length_secret_key + traditional_size + (seeded ? 32 : 0))
            throw std::invalid_argument("incorrect signature key length");
        auto secret = pqc::allocate(sig->length_secret_key);
        if (!secret)
            throw std::bad_alloc();
        std::memcpy(secret.get(), data + 9 + public_size, sig->length_secret_key);
        Key key(new HCPABESignatureKey(id, std::move(secret)), digital_signature_key_free);
        key->public_key.assign(data + 9, data + 9 + public_size);
        const auto traditional = data + 9 + public_size + sig->length_secret_key;
        if (seeded)
        {
            key->mldsa_seed.Assign(traditional + traditional_size, 32);
            CryptoPP::SecByteBlock expanded(sig->length_secret_key), pub(sig->length_public_key);
            if (CIRCL_MLDSA_Key(info->parameter, key->mldsa_seed.data(), 32, pub.data(), pub.size(), expanded.data(), expanded.size()) ||
                !CryptoPP::VerifyBufsEqual(expanded.data(), key->mldsa.get(), expanded.size()) ||
                std::memcmp(pub.data(), key->public_key.data(), pub.size()))
                throw std::invalid_argument("ML-DSA seed mismatch");
        }
        if (info->traditional == Traditional::Ed25519)
            key->ed25519 = std::make_unique<CryptoPP::ed25519Signer>(traditional);
        else if (info->traditional == Traditional::Ed448)
            key->ed448_seed.Assign(traditional, 57);
        else if (info->traditional == Traditional::EcdsaP384)
        {
            CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP> params(CryptoPP::ASN1::secp384r1());
            CryptoPP::Integer scalar(traditional, 48);
            if (scalar <= CryptoPP::Integer::Zero() || scalar >= params.GetSubgroupOrder())
                throw std::invalid_argument("invalid P-384 scalar");
            key->ecdsa = std::make_unique<Ecdsa::PrivateKey>();
            key->ecdsa->Initialize(params, scalar);
        }
        // A profile is usable only when both public and private components match.
        unsigned char challenge[32];
        CryptoPP::AutoSeededRandomPool rng;
        rng.GenerateBlock(challenge, sizeof(challenge));
        unsigned char *raw = nullptr;
        size_t length = 0;
        const int status = digital_signature_sign(key.get(), challenge, sizeof(challenge), nullptr, 0, &raw, &length);
        pqc::Bytes proof(raw, pqc::WipeFree{length});
        if (status != HCPABE_SUCCESS || digital_signature_verify(id, challenge, sizeof(challenge), nullptr, 0,
                                                                 proof.get(), length, key->public_key.data(), key->public_key.size()) != HCPABE_SUCCESS)
            throw std::invalid_argument("signature keypair mismatch");
        return key;
    }
}

extern "C"
{
    int digital_signature_export_key(const HCPABESignatureKey *key, unsigned char **encoded, size_t *encoded_len)
    {
        if (!pqc::output(encoded, encoded_len) || !key)
            return HCPABE_ERR_INVALID_PARAM;
        try
        {
            auto data = signature_keys::pkcs8_encode(*key);
            auto output = pqc::allocate(data.size());
            if (!output)
                return HCPABE_ERR_MEMORY;
            std::memcpy(output.get(), data.data(), data.size());
            *encoded_len = data.size();
            *encoded = output.release();
            return 0;
        }
        catch (const std::domain_error &)
        {
            return HCPABE_ERR_UNSUPPORTED_FORMAT;
        }
        catch (const std::bad_alloc &)
        {
            return HCPABE_ERR_MEMORY;
        }
        catch (...)
        {
            return HCPABE_ERR_INVALID_KEY;
        }
    }
    int digital_signature_import_key(const unsigned char *encoded, size_t encoded_len, HCPABESignatureKey **key)
    {
        if (!key)
            return HCPABE_ERR_INVALID_PARAM;
        *key = nullptr;
        if (!encoded || encoded_len > 16384)
            return HCPABE_ERR_INVALID_KEY;
        try
        {
            auto result = signature_keys::decode(encoded, encoded_len);
            *key = result.release();
            return 0;
        }
        catch (const std::bad_alloc &)
        {
            return HCPABE_ERR_MEMORY;
        }
        catch (...)
        {
            return HCPABE_ERR_INVALID_KEY;
        }
    }
    int digital_signature_key_public(const HCPABESignatureKey *key, int *algorithm, unsigned char **pk, size_t *pk_len)
    {
        const bool ok = pqc::output(pk, pk_len);
        if (algorithm)
            *algorithm = -1;
        if (!ok || !key || !algorithm || reinterpret_cast<void *>(algorithm) == reinterpret_cast<void *>(pk) ||
            reinterpret_cast<void *>(algorithm) == reinterpret_cast<void *>(pk_len))
            return HCPABE_ERR_INVALID_PARAM;
        const auto &data = signature_keys::public_key(*key);
        auto result = pqc::allocate(data.size());
        if (!result)
            return HCPABE_ERR_MEMORY;
        std::memcpy(result.get(), data.data(), data.size());
        *algorithm = signature_keys::algorithm(*key);
        *pk_len = data.size();
        *pk = result.release();
        return 0;
    }
    int digital_signature_generate_keypair(int algorithm, unsigned char **pk, size_t *pk_len,
                                           HCPABESignatureKey **key)
    {
        const bool output_ok = pqc::output(pk, pk_len);
        if (key)
            *key = nullptr;
        const auto info = algorithm_info(algorithm);
        if (!output_ok || !key || !info ||
            reinterpret_cast<void *>(pk) == reinterpret_cast<void *>(key) ||
            reinterpret_cast<void *>(pk_len) == reinterpret_cast<void *>(key))
            return HCPABE_ERR_INVALID_PARAM;
        try
        {
            auto sig = pqc::signature(info->parameter);
            if (!sig || !sig->sig_with_ctx_support)
                return HCPABE_ERR_CRYPTO_FAILED;
            auto public_key = pqc::allocate(sig->length_public_key + info->public_size);
            auto secret = pqc::allocate(sig->length_secret_key);
            if (!public_key || !secret)
                return HCPABE_ERR_MEMORY;
            CryptoPP::AutoSeededRandomPool seed_rng;
            CryptoPP::SecByteBlock seed(32);
            seed_rng.GenerateBlock(seed.data(), seed.size());
            if (CIRCL_MLDSA_Key(info->parameter, seed.data(), seed.size(), public_key.get(), sig->length_public_key,
                                secret.get(), sig->length_secret_key) != 0)
                return HCPABE_ERR_CRYPTO_FAILED;
            auto result = std::make_unique<HCPABECompositeKey>(algorithm, std::move(secret));
            result->mldsa_seed = std::move(seed);
            unsigned char *traditional_pk = public_key.get() + sig->length_public_key;
            if (info->traditional != Traditional::None)
            {
                CryptoPP::AutoSeededRandomPool rng;
                if (info->traditional == Traditional::Ed25519)
                {
                    result->ed25519 = std::make_unique<CryptoPP::ed25519Signer>(rng);
                    const auto &ed = static_cast<const CryptoPP::ed25519PrivateKey &>(result->ed25519->GetPrivateKey());
                    std::memcpy(traditional_pk, ed.GetPublicKeyBytePtr(), 32);
                }
                else if (info->traditional == Traditional::Ed448)
                {
                    result->ed448_seed.New(57);
                    rng.GenerateBlock(result->ed448_seed, 57);
                    if (CIRCL_Ed448_PublicKey(result->ed448_seed, traditional_pk) != 0)
                        return HCPABE_ERR_CRYPTO_FAILED;
                }
                else
                {
                    result->ecdsa = std::make_unique<Ecdsa::PrivateKey>();
                    result->ecdsa->Initialize(rng, CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP>(CryptoPP::ASN1::secp384r1()));
                    Ecdsa::PublicKey public_ec;
                    result->ecdsa->MakePublicKey(public_ec);
                    public_ec.GetGroupParameters().GetCurve().EncodePoint(traditional_pk, public_ec.GetPublicElement(), false);
                }
            }
            result->public_key.assign(public_key.get(), public_key.get() + sig->length_public_key + info->public_size);
            *pk_len = sig->length_public_key + info->public_size;
            *pk = public_key.release();
            *key = result.release();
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

    void digital_signature_key_free(HCPABESignatureKey *key) { delete key; }
    void composite_signature_key_free(HCPABECompositeKey *key) { digital_signature_key_free(key); }

    int composite_signature_generate_keypair(int algorithm, unsigned char **pk, size_t *pk_len,
                                             HCPABECompositeKey **key)
    {
        if (!composite(algorithm))
        {
            pqc::output(pk, pk_len);
            if (key)
                *key = nullptr;
            return HCPABE_ERR_INVALID_PARAM;
        }
        return digital_signature_generate_keypair(algorithm, pk, pk_len, key);
    }

    int composite_signature_sign_prehashed(const HCPABECompositeKey *key,
                                           const unsigned char *prehash, size_t prehash_len, const unsigned char *context, size_t context_len,
                                           unsigned char **signature, size_t *signature_len)
    {
        if (!pqc::output(signature, signature_len) || !key || !composite(key->algorithm) ||
            !prehash || prehash_len != 64 || !valid_context(context, context_len))
            return HCPABE_ERR_INVALID_PARAM;
        try
        {
            const auto &info = *algorithm_info(key->algorithm);
            auto sig = pqc::signature(info.parameter);
            if (!sig || !sig->sig_with_ctx_support)
                return HCPABE_ERR_CRYPTO_FAILED;
            const auto message = representative(info, prehash, context, context_len);
            auto result = pqc::allocate(sig->length_signature + info.signature_max);
            if (!result)
                return HCPABE_ERR_MEMORY;
            size_t length = 0, traditional_length = 0;
            if (OQS_SIG_sign_with_ctx_str(sig.get(), result.get(), &length, message.data(), message.size(),
                                          reinterpret_cast<const unsigned char *>(info.label), std::strlen(info.label),
                                          key->mldsa.get()) != OQS_SUCCESS ||
                length != sig->length_signature)
                return HCPABE_ERR_CRYPTO_FAILED;
            if (info.traditional == Traditional::Ed25519)
            {
                traditional_length = key->ed25519->SignMessage(CryptoPP::NullRNG(),
                                                               message.data(), message.size(), result.get() + length);
            }
            else if (info.traditional == Traditional::Ed448)
            {
                if (CIRCL_Ed448_Sign(key->ed448_seed, message.data(), message.size(), result.get() + length) != 0)
                    return HCPABE_ERR_CRYPTO_FAILED;
                traditional_length = 114;
            }
            else
            {
                CryptoPP::AutoSeededRandomPool rng;
                unsigned char p1363[96];
                if (Ecdsa::Signer(*key->ecdsa).SignMessage(rng, message.data(), message.size(), p1363) != sizeof(p1363))
                    return HCPABE_ERR_CRYPTO_FAILED;
                traditional_length = CryptoPP::DSAConvertSignatureFormat(result.get() + length, info.signature_max,
                                                                         CryptoPP::DSA_DER, p1363, sizeof(p1363), CryptoPP::DSA_P1363);
            }
            if (!traditional_length || traditional_length > info.signature_max)
                return HCPABE_ERR_CRYPTO_FAILED;
            *signature_len = length + traditional_length;
            *signature = result.release();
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

    int digital_signature_sign(const HCPABESignatureKey *key,
                               const unsigned char *message, size_t message_len, const unsigned char *context, size_t context_len,
                               unsigned char **signature, size_t *signature_len)
    {
        if (!pqc::output(signature, signature_len) || !key || !algorithm_info(key->algorithm) ||
            (!message && message_len) || !valid_context(context, context_len))
            return HCPABE_ERR_INVALID_PARAM;
        try
        {
            if (composite(key->algorithm))
            {
                unsigned char hash[64];
                digest(key->algorithm, message, message_len, hash);
                return composite_signature_sign_prehashed(key, hash, sizeof(hash), context, context_len, signature, signature_len);
            }
            auto sig = pqc::signature(algorithm_info(key->algorithm)->parameter);
            if (!sig || !sig->sig_with_ctx_support)
                return HCPABE_ERR_CRYPTO_FAILED;
            auto result = pqc::allocate(sig->length_signature);
            if (!result)
                return HCPABE_ERR_MEMORY;
            const unsigned char empty = 0;
            size_t length = 0;
            if (OQS_SIG_sign_with_ctx_str(sig.get(), result.get(), &length,
                                          message ? message : &empty, message_len, context, context_len, key->mldsa.get()) != OQS_SUCCESS ||
                length != sig->length_signature)
                return HCPABE_ERR_CRYPTO_FAILED;
            *signature_len = length;
            *signature = result.release();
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

    int composite_signature_sign(const HCPABECompositeKey *key,
                                 const unsigned char *message, size_t message_len, const unsigned char *context, size_t context_len,
                                 unsigned char **signature, size_t *signature_len)
    {
        if (!key || !composite(key->algorithm))
        {
            pqc::output(signature, signature_len);
            return HCPABE_ERR_INVALID_PARAM;
        }
        return digital_signature_sign(key, message, message_len, context, context_len, signature, signature_len);
    }

    int composite_signature_verify_prehashed(int algorithm,
                                             const unsigned char *prehash, size_t prehash_len, const unsigned char *context, size_t context_len,
                                             const unsigned char *signature, size_t signature_len, const unsigned char *pk, size_t pk_len)
    {
        if (!composite(algorithm) || !prehash || prehash_len != 64 || !pk || !signature ||
            !valid_context(context, context_len))
            return HCPABE_ERR_INVALID_PARAM;
        try
        {
            const auto &info = *algorithm_info(algorithm);
            auto sig = pqc::signature(info.parameter);
            if (!sig || !sig->sig_with_ctx_support)
                return HCPABE_ERR_CRYPTO_FAILED;
            if (pk_len != sig->length_public_key + info.public_size)
                return HCPABE_ERR_INVALID_KEY;
            if (signature_len < sig->length_signature || signature_len > sig->length_signature + info.signature_max ||
                (info.traditional != Traditional::EcdsaP384 && signature_len != sig->length_signature + info.signature_max))
                return HCPABE_ERR_SIGNATURE_INVALID;
            const auto message = representative(info, prehash, context, context_len);
            const bool pq_valid = OQS_SIG_verify_with_ctx_str(sig.get(), message.data(), message.size(),
                                                              signature, sig->length_signature, reinterpret_cast<const unsigned char *>(info.label),
                                                              std::strlen(info.label), pk) == OQS_SUCCESS;
            const bool traditional_valid = traditional_verify(info, pk + sig->length_public_key, message,
                                                              signature + sig->length_signature, signature_len - sig->length_signature);
            return pq_valid && traditional_valid ? HCPABE_SUCCESS : HCPABE_ERR_SIGNATURE_INVALID;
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

    int digital_signature_verify(int algorithm,
                                 const unsigned char *message, size_t message_len, const unsigned char *context, size_t context_len,
                                 const unsigned char *signature, size_t signature_len, const unsigned char *pk, size_t pk_len)
    {
        const auto info = algorithm_info(algorithm);
        if (!info || (!message && message_len) || !valid_context(context, context_len) || !signature || !pk)
            return HCPABE_ERR_INVALID_PARAM;
        try
        {
            if (composite(algorithm))
            {
                unsigned char hash[64];
                digest(algorithm, message, message_len, hash);
                return composite_signature_verify_prehashed(algorithm, hash, sizeof(hash), context, context_len,
                                                            signature, signature_len, pk, pk_len);
            }
            auto sig = pqc::signature(info->parameter);
            if (!sig || !sig->sig_with_ctx_support)
                return HCPABE_ERR_CRYPTO_FAILED;
            if (pk_len != sig->length_public_key)
                return HCPABE_ERR_INVALID_KEY;
            if (signature_len != sig->length_signature)
                return HCPABE_ERR_SIGNATURE_INVALID;
            const unsigned char empty = 0;
            return OQS_SIG_verify_with_ctx_str(sig.get(), message ? message : &empty, message_len,
                                               signature, signature_len, context, context_len, pk) == OQS_SUCCESS
                       ? HCPABE_SUCCESS
                       : HCPABE_ERR_SIGNATURE_INVALID;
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

    int composite_signature_verify(int algorithm,
                                   const unsigned char *message, size_t message_len, const unsigned char *context, size_t context_len,
                                   const unsigned char *signature, size_t signature_len, const unsigned char *pk, size_t pk_len)
    {
        if (!composite(algorithm))
            return HCPABE_ERR_INVALID_PARAM;
        return digital_signature_verify(algorithm, message, message_len, context, context_len,
                                        signature, signature_len, pk, pk_len);
    }
}
