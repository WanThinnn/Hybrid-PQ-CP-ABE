// SPDX-License-Identifier: Apache-2.0
#include "../../crypto/pqc-internal.h"
#include "../keys/signature-key-internal.h"
#include "pqc-underskrift/pqc_underskrift_ffi.h"
#include <cryptopp/osrng.h>
#include <cstring>
#include <ctime>
#include <stdexcept>

namespace
{
    struct Error
    {
        int code;
    };
    void check(bool ok, int code = HCPABE_ERR_INVALID_PARAM)
    {
        if (!ok)
            throw Error{code};
    }
    void bridge(int code) { check(code == PQPDF_OK, HCPABE_ERR_UNSUPPORTED_FORMAT); }
    template <class F>
    int run(F action)
    {
        try
        {
            action();
            return HCPABE_SUCCESS;
        }
        catch (const Error &e)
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
        catch (...)
        {
            return HCPABE_ERR_CRYPTO_FAILED;
        }
    }
    struct Buffer
    {
        pqpdf_buffer value{};
        ~Buffer() { pqpdf_buffer_free(&value); }
    };
    struct Verification
    {
        pqpdf_verification value{};
        ~Verification() { pqpdf_verification_free(&value); }
    };
    struct Certificate
    {
        pqcert_information value{};
        ~Certificate() { pqcert_information_free(&value); }
        void load(const unsigned char *data, size_t size)
        {
            check(data && size && size <= 1024 * 1024);
            bridge(pqcert_inspect(data, size, &value));
        }
        void time(uint64_t at) const
        {
            check(value.not_before < value.not_after && at >= value.not_before && at <= value.not_after,
                  HCPABE_ERR_INVALID_KEY);
        }
    };
    bool equal(const pqpdf_buffer &a, const pqpdf_buffer &b)
    {
        return a.len == b.len && !std::memcmp(a.data, b.data, a.len);
    }
    void copy(const pqpdf_buffer &value, unsigned char **out, size_t *size)
    {
        auto bytes = pqc::allocate(value.len ? value.len : 1);
        if (!bytes)
            throw std::bad_alloc();
        if (value.len)
            std::memcpy(bytes.get(), value.data, value.len);
        *size = value.len;
        *out = bytes.release();
    }
    void input(const unsigned char *pdf, size_t size) { check(pdf && size && size <= 64 * 1024 * 1024); }
    void verify_crypto(const pqpdf_verification &value)
    {
        Certificate cert;
        cert.load(value.certificate_der.data, value.certificate_der.len);
        check(cert.value.algorithm == value.algorithm, HCPABE_ERR_INVALID_KEY);
        int status = value.algorithm < 4 ? composite_signature_verify_prehashed(value.algorithm,
                                                                                value.attrs_hash.data, value.attrs_hash.len, nullptr, 0, value.signature.data, value.signature.len,
                                                                                cert.value.public_key.data, cert.value.public_key.len)
                                         : digital_signature_verify(value.algorithm,
                                                                    value.attrs_hash.data, value.attrs_hash.len, nullptr, 0, value.signature.data, value.signature.len,
                                                                    cert.value.public_key.data, cert.value.public_key.len);
        check(status == HCPABE_SUCCESS, status);
    }
    size_t verify_all(const unsigned char *pdf, size_t size)
    {
        for (size_t i = 0; i < 64; ++i)
        {
            Verification sig;
            int status = pqpdf_extract(pdf, size, i, &sig.value);
            if (status == PQPDF_NOT_FOUND)
                return i;
            bridge(status);
            verify_crypto(sig.value);
        }
        throw Error{HCPABE_ERR_INVALID_PARAM};
    }
}

extern "C"
{
    int signature_csr_verify(const unsigned char *csr, size_t csr_len, int algorithm, const unsigned char *pk, size_t pk_len)
    {
        return run([&]
                   {
            check(csr && csr_len && pk && pk_len); Certificate info;
            bridge(pqcsr_inspect(csr,csr_len,&info.value));
            check(info.value.algorithm==algorithm && info.value.public_key.len==pk_len &&
                  !std::memcmp(info.value.public_key.data,pk,pk_len),HCPABE_ERR_INVALID_KEY);
            const int status=digital_signature_verify(algorithm,info.value.tbs.data,info.value.tbs.len,nullptr,0,
                info.value.signature.data,info.value.signature.len,pk,pk_len); check(status==0,status); });
    }
    int signature_csr_create(const HCPABESignatureKey *key, const char *subject, unsigned char **out, size_t *size)
    {
        if (!pqc::output(out, size))
            return HCPABE_ERR_INVALID_PARAM;
        return run([&]
                   {
            check(key && subject && *subject && std::strlen(subject)<=4096);
            const auto &pk=signature_keys::public_key(*key);
            const int alg=signature_keys::algorithm(*key);
            Buffer info, csr; bridge(pqcsr_prepare(pk.data(),pk.size(),alg,
                reinterpret_cast<const unsigned char *>(subject),std::strlen(subject),&info.value));
            unsigned char *raw=nullptr; size_t sig_size=0;
            const int status=digital_signature_sign(key,info.value.data,info.value.len,nullptr,0,&raw,&sig_size);
            pqc::Bytes sig(raw,pqc::WipeFree{sig_size}); check(status==0,status);
            bridge(pqcsr_finalize(info.value.data,info.value.len,alg,sig.get(),sig_size,&csr.value)); copy(csr.value,out,size); });
    }
    int user_profile_csr(const HCPABEUserProfile *profile, const char *subject, unsigned char **out, size_t *size)
    {
        return signature_csr_create(signature_keys::profile_key(profile), subject, out, size);
    }
    int digital_signature_import_ml_dsa(int parameter, const unsigned char *pk, size_t pk_len,
                                        const unsigned char *sk, size_t sk_len, HCPABESignatureKey **key)
    {
        if (!key)
            return HCPABE_ERR_INVALID_PARAM;
        *key = nullptr;
        return run([&]
                   {
            size_t public_size=0, private_size=0, sig_size=0;
            int status = ml_dsa_get_sizes(parameter, &public_size, &private_size, &sig_size);
            check(status == HCPABE_SUCCESS, status);
            check(pk && sk && pk_len == public_size && sk_len == private_size, HCPABE_ERR_INVALID_KEY);
            CryptoPP::SecByteBlock encoded(9 + pk_len + sk_len);
            std::memcpy(encoded.data(), "HCPASK01", 8); encoded[8] = static_cast<unsigned char>(parameter);
            std::memcpy(encoded.data()+9, pk, pk_len); std::memcpy(encoded.data()+9+pk_len, sk, sk_len);
            auto imported = signature_keys::decode(encoded.data(), encoded.size());
            *key = imported.release(); });
    }

    int signature_certificate_issue(const HCPABESignatureKey *key, int subject_algorithm,
                                    const unsigned char *subject_pk, size_t subject_pk_len, const char *subject,
                                    uint64_t not_before, uint64_t not_after, int ca, const unsigned char *issuer, size_t issuer_len,
                                    unsigned char **out, size_t *size)
    {
        if (!pqc::output(out, size))
            return HCPABE_ERR_INVALID_PARAM;
        return run([&]
                   {
            check(key && subject && *subject && std::strlen(subject) <= 4096 && subject_pk && subject_pk_len);
            const auto &pk = signature_keys::public_key(*key);
            int algorithm = signature_keys::algorithm(*key);
            if (issuer_len) {
                Certificate parent; parent.load(issuer, issuer_len);
                check(parent.value.is_ca && parent.value.algorithm == algorithm && parent.value.public_key.len == pk.size() &&
                      !std::memcmp(parent.value.public_key.data, pk.data(), pk.size()), HCPABE_ERR_INVALID_KEY);
                check(not_before >= parent.value.not_before && not_after <= parent.value.not_after, HCPABE_ERR_INVALID_KEY);
                check(!ca || parent.value.path_limit != 0,HCPABE_ERR_INVALID_KEY);
            } else {
                check(!issuer && subject_algorithm == algorithm && subject_pk_len == pk.size() &&
                      !std::memcmp(subject_pk, pk.data(), pk.size()), HCPABE_ERR_INVALID_KEY);
            }
            unsigned char serial[20]; CryptoPP::AutoSeededRandomPool rng;
            rng.GenerateBlock(serial, sizeof(serial)); serial[0] = (serial[0] & 0x7f) | 1;
            Buffer tbs, cert;
            bridge(pqcert_prepare(subject_pk, subject_pk_len, subject_algorithm,
                reinterpret_cast<const unsigned char *>(subject), std::strlen(subject), serial, sizeof(serial),
                not_before, not_after, ca, issuer, issuer_len, algorithm, &tbs.value));
            unsigned char *raw = nullptr; size_t sig_size = 0;
            int status = digital_signature_sign(key, tbs.value.data, tbs.value.len, nullptr, 0, &raw, &sig_size);
            pqc::Bytes sig(raw, pqc::WipeFree{sig_size}); check(status == HCPABE_SUCCESS, status);
            bridge(pqcert_finalize(tbs.value.data, tbs.value.len, sig.get(), sig_size, &cert.value));
            copy(cert.value, out, size); });
    }

    int signature_certificate_verify_chain(const unsigned char *leaf, size_t leaf_len,
                                           const unsigned char *const *chain, const size_t *lengths, size_t count,
                                           const unsigned char *anchor, size_t anchor_len, uint64_t at)
    {
        return run([&]
                   {
            check(count <= 16 && (!count || (chain && lengths)) && anchor && anchor_len);
            const unsigned char *current = leaf; size_t current_len = leaf_len;
            Certificate leaf_info;leaf_info.load(leaf,leaf_len);
            const size_t leaf_ca=leaf_info.value.is_ca ? 1 : 0;
            for (size_t i = 0; i <= count; ++i) {
                Certificate child; child.load(current, current_len); child.time(at);
                if (current_len == anchor_len && !std::memcmp(current, anchor, anchor_len)) {
                    check(i == count, HCPABE_ERR_INVALID_KEY); return;
                }
                const unsigned char *parent_der = i < count ? chain[i] : anchor;
                size_t parent_len = i < count ? lengths[i] : anchor_len;
                Certificate parent; parent.load(parent_der, parent_len); parent.time(at);
                check(parent.value.is_ca && equal(child.value.issuer, parent.value.subject) &&
                      child.value.signature_algorithm == parent.value.algorithm, HCPABE_ERR_INVALID_KEY);
                check(parent.value.path_limit < 0 || static_cast<size_t>(parent.value.path_limit) >= i+leaf_ca, HCPABE_ERR_INVALID_KEY);
                int status = digital_signature_verify(parent.value.algorithm, child.value.tbs.data, child.value.tbs.len,
                    nullptr, 0, child.value.signature.data, child.value.signature.len,
                    parent.value.public_key.data, parent.value.public_key.len);
                check(status == HCPABE_SUCCESS, status);
                current = parent_der; current_len = parent_len;
            } });
    }

    int pdf_signature_sign(const HCPABESignatureKey *key, const unsigned char *certificate, size_t certificate_len,
                           const unsigned char *const *chain, const size_t *lengths, size_t count,
                           const unsigned char *pdf, size_t pdf_size, unsigned char **out, size_t *size)
    {
        if (!pqc::output(out, size))
            return HCPABE_ERR_INVALID_PARAM;
        return run([&]
                   {
            check(key && count <= 16 && (!count || (chain && lengths))); input(pdf, pdf_size);
            for (size_t i=0; i<count; ++i) check(chain[i] && lengths[i] && lengths[i] <= 1024*1024);
            Certificate cert; cert.load(certificate, certificate_len); cert.time(static_cast<uint64_t>(std::time(nullptr)));
            const auto &pk = signature_keys::public_key(*key);
            const int algorithm = signature_keys::algorithm(*key);
            check(cert.value.algorithm == algorithm && cert.value.public_key.len == pk.size() &&
                  !std::memcmp(cert.value.public_key.data, pk.data(), pk.size()), HCPABE_ERR_INVALID_KEY);
            const size_t previous = verify_all(pdf, pdf_size);
            struct State { pqpdf_prepared *value = nullptr; ~State() { pqpdf_prepared_free(&value); } } state;
            Buffer data, result;
            bridge(pqpdf_prepare(pdf, pdf_size, certificate, certificate_len, chain, lengths, count, algorithm, &state.value, &data.value));
            unsigned char *raw = nullptr; size_t sig_size = 0;
            int status = algorithm < 4 ? composite_signature_sign_prehashed(key, data.value.data, data.value.len,
                nullptr, 0, &raw, &sig_size) : digital_signature_sign(key, data.value.data, data.value.len, nullptr, 0, &raw, &sig_size);
            pqc::Bytes sig(raw, pqc::WipeFree{sig_size}); check(status == HCPABE_SUCCESS, status);
            bridge(pqpdf_finalize(&state.value, sig.get(), sig_size, &result.value));
            check(verify_all(result.value.data, result.value.len) == previous + 1, HCPABE_ERR_SIGNATURE_INVALID);
            copy(result.value, out, size); });
    }

    int pdf_signature_verify(const unsigned char *pdf, size_t pdf_size, size_t index,
                             const unsigned char *expected, size_t expected_len, uint64_t at, int require_current, int *algorithm)
    {
        if (algorithm)
            *algorithm = -1;
        return run([&]
                   {
            input(pdf, pdf_size); check(algorithm && expected && expected_len && (require_current == 0 || require_current == 1));
            Verification sig; bridge(pqpdf_extract(pdf, pdf_size, index, &sig.value));
            check(expected_len == sig.value.certificate_der.len &&
                  !std::memcmp(expected, sig.value.certificate_der.data, expected_len), HCPABE_ERR_INVALID_KEY);
            Certificate cert; cert.load(expected, expected_len); cert.time(at);
            check(!require_current || sig.value.covers_current_document, HCPABE_ERR_SIGNATURE_INVALID);
            verify_crypto(sig.value); *algorithm = sig.value.algorithm; });
    }

    int pdf_signature_certificate(const unsigned char *pdf, size_t pdf_size, size_t index, unsigned char **out, size_t *size)
    {
        if (!pqc::output(out, size))
            return HCPABE_ERR_INVALID_PARAM;
        return run([&]
                   { input(pdf, pdf_size); Verification sig;
            bridge(pqpdf_extract(pdf, pdf_size, index, &sig.value)); copy(sig.value.certificate_der, out, size); });
    }
    int user_profile_certificate(const HCPABEUserProfile *profile, const char *name, uint64_t nb, uint64_t na,
                                 int ca, unsigned char **out, size_t *size)
    {
        const auto key = signature_keys::profile_key(profile);
        if (!key)
        {
            pqc::output(out, size);
            return HCPABE_ERR_INVALID_PARAM;
        }
        const auto &pk = signature_keys::public_key(*key);
        return signature_certificate_issue(key, signature_keys::algorithm(*key), pk.data(), pk.size(), name,
                                           nb, na, ca, nullptr, 0, out, size);
    }
    int user_profile_sign_pdf(const HCPABEUserProfile *profile, const unsigned char *cert, size_t cert_len,
                              const unsigned char *const *chain, const size_t *lengths, size_t count, const unsigned char *pdf, size_t pdf_size,
                              unsigned char **out, size_t *size)
    {
        return pdf_signature_sign(signature_keys::profile_key(profile), cert, cert_len, chain, lengths, count, pdf, pdf_size, out, size);
    }
}
