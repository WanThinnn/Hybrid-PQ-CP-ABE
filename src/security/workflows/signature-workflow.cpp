// SPDX-License-Identifier: Apache-2.0
#include "../../crypto/pqc-internal.h"
#include "../keys/signature-key-internal.h"
#include "signature-workflow-internal.h"
#include "../documents/document-adapter.h"
#include "pqc-underskrift/pqc_underskrift_ffi.h"
#include <cstring>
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
    void success(int code) { check(code == HCPABE_SUCCESS, code); }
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
            return HCPABE_ERR_INVALID_PARAM;
        }
        catch (...)
        {
            return HCPABE_ERR_CRYPTO_FAILED;
        }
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
        void release(unsigned char **out, size_t *length)
        {
            *out = data;
            *length = size;
            data = nullptr;
            size = 0;
        }
    };
    constexpr size_t limit = 64 * 1024 * 1024;
    const unsigned char ct_context[] = "HCPABE-CIPHERTEXT-V1";
    const unsigned char document_context[] = "HCPABE-DOCUMENT-PAYLOAD-V1";
    const document_signatures::Adapter &adapter(HCPABEDocumentFormat format)
    {
        const auto result = document_signatures::find(format);
        check(result != nullptr, HCPABE_ERR_UNSUPPORTED_FORMAT);
        return *result;
    }
    void put(unsigned char *p, uint64_t value, size_t n)
    {
        for (size_t i = 0; i < n; ++i)
        {
            p[i] = static_cast<unsigned char>(value);
            value >>= 8;
        }
    }
    uint64_t get(const unsigned char *p, size_t n)
    {
        uint64_t value = 0;
        for (size_t i = 0; i < n; ++i)
            value |= uint64_t(p[i]) << (8 * i);
        return value;
    }
    void copy(const unsigned char *p, size_t n, unsigned char **out, size_t *length)
    {
        auto data = pqc::allocate(n ? n : 1);
        if (!data)
            throw std::bad_alloc();
        if (n)
            std::memcpy(data.get(), p, n);
        *out = data.release();
        *length = n;
    }
    CryptoPP::SecByteBlock append_signature(const HCPABESignatureKey *key,
                                            const CryptoPP::SecByteBlock &body, const unsigned char *context, size_t context_len)
    {
        Output sig;
        success(digital_signature_sign(key, body.data(), body.size(), context, context_len, &sig.data, &sig.size));
        CryptoPP::SecByteBlock result(body.size() + sig.size);
        std::memcpy(result.data(), body.data(), body.size());
        std::memcpy(result.data() + body.size(), sig.data, sig.size);
        return result;
    }
    void encrypt_signed_document(HCPABEDocumentFormat format, const HCPABESignatureKey *key, const unsigned char *document, size_t document_len,
                                 const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int bits, const char *policy,
                                 unsigned char **out, size_t *length)
    {
        check(key && policy && document && document_len && document_len <= limit);
        if (!bits)
            bits = 256;
        check(bits == 128 || bits == 192 || bits == 256);
        const size_t policy_len = std::strlen(policy);
        check(policy_len && policy_len <= 16384);
        CryptoPP::SecByteBlock body(24 + policy_len + document_len);
        std::memcpy(body.data(), "HCPADOC1", 8);
        body[8] = static_cast<unsigned char>(format);
        body[9] = static_cast<unsigned char>(signature_keys::algorithm(*key));
        body[10] = static_cast<unsigned char>(scheme);
        body[11] = static_cast<unsigned char>(bits / 8);
        put(body.data() + 12, policy_len, 4);
        put(body.data() + 16, document_len, 8);
        std::memcpy(body.data() + 24, policy, policy_len);
        std::memcpy(body.data() + 24 + policy_len, document, document_len);
        auto packet = append_signature(key, body, document_context, sizeof(document_context) - 1);
        success(hybrid_cpabe_encryptBuffer_with_params(abe_pk, abe_pk_len, packet.data(), packet.size(), policy, out, length, scheme, bits));
    }
}

namespace signature_workflows
{
    int hybrid_cpabe_signBuffer_ciphertext(const HCPABESignatureKey *key, const unsigned char *ct, size_t ct_len,
                                           const unsigned char *meta, size_t meta_len, unsigned char **out, size_t *size)
    {
        if (!pqc::output(out, size))
            return HCPABE_ERR_INVALID_PARAM;
        return run([&]
                   {
            check(key && ct && ct_len && ct_len<=limit && meta_len<=65536 && (meta || !meta_len));
            CryptoPP::SecByteBlock body(21+meta_len+ct_len);
            std::memcpy(body.data(),"HCPACT01",8); body[8]=static_cast<unsigned char>(signature_keys::algorithm(*key));
            put(body.data()+9,meta_len,4); put(body.data()+13,ct_len,8);
            if(meta_len) std::memcpy(body.data()+21,meta,meta_len);
            std::memcpy(body.data()+21+meta_len,ct,ct_len);
            auto result=append_signature(key,body,ct_context,sizeof(ct_context)-1);
            copy(result.data(),result.size(),out,size); });
    }
    int hybrid_cpabe_verifyBuffer_ciphertext(int algorithm, const unsigned char *pk, size_t pk_len,
                                             const unsigned char *envelope, size_t size, const unsigned char *meta, size_t meta_len,
                                             unsigned char **ct, size_t *ct_len)
    {
        if (!pqc::output(ct, ct_len))
            return HCPABE_ERR_INVALID_PARAM;
        return run([&]
                   {
            check(envelope && size>=21 && size<=limit+131072 && pk && pk_len && meta_len<=65536 && (meta || !meta_len));
            check(!std::memcmp(envelope,"HCPACT01",8) && envelope[8]==algorithm,HCPABE_ERR_SIGNATURE_INVALID);
            const auto actual_meta=get(envelope+9,4), actual_ct=get(envelope+13,8);
            check(actual_meta==meta_len && actual_ct && actual_ct<=limit && actual_meta<=size-21 && actual_ct<=size-21-actual_meta,
                  HCPABE_ERR_SIGNATURE_INVALID);
            check(!meta_len || !std::memcmp(envelope+21,meta,meta_len),HCPABE_ERR_SIGNATURE_INVALID);
            size_t body=21+meta_len+static_cast<size_t>(actual_ct);
            success(digital_signature_verify(algorithm,envelope,body,ct_context,sizeof(ct_context)-1,
                envelope+body,size-body,pk,pk_len));
            copy(envelope+21+meta_len,static_cast<size_t>(actual_ct),ct,ct_len); });
    }
    int hybrid_cpabe_encryptBuffer_and_sign_document_with_params(HCPABEDocumentFormat format, const HCPABESignatureKey *key, const unsigned char *cert, size_t cert_len,
                                                                 const unsigned char *const *chain, const size_t *lengths, size_t count,
                                                                 const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int bits,
                                                                 const unsigned char *document, size_t document_len, const char *policy, unsigned char **ct, size_t *ct_len)
    {
        if (!pqc::output(ct, ct_len))
            return HCPABE_ERR_INVALID_PARAM;
        return run([&]
                   { (void)adapter(format); check(key && abe_pk && abe_pk_len && policy); Output signed_document;
            success(adapter(format).sign(key,cert,cert_len,chain,lengths,count,document,document_len,&signed_document.data,&signed_document.size));
            encrypt_signed_document(format,key,signed_document.data,signed_document.size,abe_pk,abe_pk_len,scheme,bits,policy,ct,ct_len); });
    }
    int hybrid_cpabe_decryptBuffer_and_verify_document(HCPABEDocumentFormat format, const unsigned char *abe_sk, size_t abe_sk_len,
                                                       const unsigned char *ct, size_t ct_len, const unsigned char *expected, size_t expected_len,
                                                       size_t index, uint64_t at, int current, unsigned char **document, size_t *document_len)
    {
        if (!pqc::output(document, document_len))
            return HCPABE_ERR_INVALID_PARAM;
        return run([&]
                   { (void)adapter(format);
            check(ct && ct_len>=4 && expected && expected_len);
            check(ct[0]==3 && ct[3]==0,HCPABE_ERR_VERSION_MISMATCH);
            Output packet; success(hybrid_cpabe_decryptBuffer(abe_sk,abe_sk_len,ct,ct_len,&packet.data,&packet.size));
            check(packet.size>=24 && !std::memcmp(packet.data,"HCPADOC1",8),HCPABE_ERR_UNSUPPORTED_FORMAT);
            check(packet.data[8]==format && packet.data[10]==ct[1] && packet.data[11]==ct[2],HCPABE_ERR_SIGNATURE_INVALID);
            const size_t policy=static_cast<size_t>(get(packet.data+12,4)); const uint64_t length=get(packet.data+16,8);
            check(policy && policy<=16384 && policy<=packet.size-24 && length && length<=limit && length<=packet.size-24-policy,
                  HCPABE_ERR_SIGNATURE_INVALID);
            const size_t body=24+policy+static_cast<size_t>(length);
            struct Info { pqcert_information value{}; ~Info(){pqcert_information_free(&value);} } cert;
            check(pqcert_inspect(expected,expected_len,&cert.value)==0,HCPABE_ERR_INVALID_KEY);
            check(packet.data[9]==cert.value.algorithm,HCPABE_ERR_SIGNATURE_INVALID);
            success(digital_signature_verify(cert.value.algorithm,packet.data,body,document_context,sizeof(document_context)-1,
                packet.data+body,packet.size-body,cert.value.public_key.data,cert.value.public_key.len));
            int algorithm=-1;
            success(adapter(format).verify(packet.data+24+policy,static_cast<size_t>(length),index,expected,expected_len,at,current,&algorithm));
            copy(packet.data+24+policy,static_cast<size_t>(length),document,document_len); });
    }
    int user_profile_encryptBuffer_and_sign_document_with_params(HCPABEDocumentFormat format, const HCPABEUserProfile *profile, const unsigned char *cert, size_t cert_len,
                                                                 const unsigned char *const *chain, const size_t *lengths, size_t count,
                                                                 const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int bits,
                                                                 const unsigned char *document, size_t document_len, const char *policy, unsigned char **ct, size_t *ct_len)
    {
        return signature_workflows::hybrid_cpabe_encryptBuffer_and_sign_document_with_params(format, signature_keys::profile_key(profile), cert, cert_len, chain, lengths, count,
                                                                                             abe_pk, abe_pk_len, scheme, bits, document, document_len, policy, ct, ct_len);
    }
    int user_profile_decryptBuffer_and_verify_document(HCPABEDocumentFormat format, const HCPABEUserProfile *profile, const unsigned char *ct, size_t ct_len,
                                                       const unsigned char *cert, size_t cert_len, size_t index, uint64_t at, int current,
                                                       unsigned char **document, size_t *document_len)
    {
        if (!pqc::output(document, document_len))
            return HCPABE_ERR_INVALID_PARAM;
        return run([&]
                   { (void)adapter(format); const auto &abe=signature_keys::profile_abe(profile);
            success(signature_workflows::hybrid_cpabe_decryptBuffer_and_verify_document(format, abe.data(),abe.size(),ct,ct_len,cert,cert_len,index,at,current,document,document_len)); });
    }
    int hybrid_cpabe_countersignBuffer_document_with_params(HCPABEDocumentFormat format, const HCPABESignatureKey *server_key,
                                                            const unsigned char *server_cert, size_t server_cert_len, const unsigned char *const *chain,
                                                            const size_t *lengths, size_t count, const unsigned char *abe_sk, size_t abe_sk_len,
                                                            const unsigned char *ct, size_t ct_len, const unsigned char *user_cert, size_t user_cert_len, uint64_t at,
                                                            const unsigned char *abe_pk, size_t abe_pk_len, CPABEScheme scheme, int bits, const char *policy,
                                                            unsigned char **out, size_t *size)
    {
        if (!pqc::output(out, size))
            return HCPABE_ERR_INVALID_PARAM;
        return run([&]
                   { (void)adapter(format); Output document;
            success(signature_workflows::hybrid_cpabe_decryptBuffer_and_verify_document(format, abe_sk,abe_sk_len,ct,ct_len,user_cert,user_cert_len,0,at,1,&document.data,&document.size));
            success(signature_workflows::hybrid_cpabe_encryptBuffer_and_sign_document_with_params(format, server_key,server_cert,server_cert_len,chain,lengths,count,
                abe_pk,abe_pk_len,scheme,bits,document.data,document.size,policy,out,size)); });
    }
    int hybrid_cpabe_updateBuffer_signature_document_from_detached(HCPABEDocumentFormat format, const HCPABESignatureKey *key, const unsigned char *cert, size_t cert_len,
                                                                   const unsigned char *document, size_t document_len, int old_algorithm, const unsigned char *old_pk, size_t old_pk_len,
                                                                   const unsigned char *sig, size_t sig_len, const unsigned char *context, size_t context_len,
                                                                   unsigned char **out, size_t *size)
    {
        if (!pqc::output(out, size))
            return HCPABE_ERR_INVALID_PARAM;
        return run([&]
                   { (void)adapter(format);
            success(digital_signature_verify(old_algorithm,document,document_len,context,context_len,sig,sig_len,old_pk,old_pk_len));
            success(adapter(format).sign(key,cert,cert_len,nullptr,nullptr,0,document,document_len,out,size)); });
    }
    int hybrid_cpabe_updateBuffer_signature_document_from_ciphertext(HCPABEDocumentFormat format, const HCPABESignatureKey *key, const unsigned char *cert, size_t cert_len,
                                                                     const unsigned char *abe_sk, size_t abe_sk_len, const unsigned char *old_pk, size_t old_pk_len,
                                                                     const unsigned char *ct, size_t ct_len, unsigned char **out, size_t *size)
    {
        if (!pqc::output(out, size))
            return HCPABE_ERR_INVALID_PARAM;
        return run([&]
                   { (void)adapter(format); Output document;
            success(hybrid_cpabe_decryptBuffer_and_verify(abe_sk,abe_sk_len,old_pk,old_pk_len,ct,ct_len,&document.data,&document.size));
            success(adapter(format).sign(key,cert,cert_len,nullptr,nullptr,0,document.data,document.size,out,size)); });
    }

}
