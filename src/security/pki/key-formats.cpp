// SPDX-License-Identifier: Apache-2.0
#include "../keys/signature-key-internal.h"
#include "der-internal.h"
#include "pfx-mac-internal.h"
#include "../../crypto/pqc-internal.h"
#include "pqc-underskrift/pqc_underskrift_ffi.h"
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/hmac.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/osrng.h>
#include <cryptopp/sha.h>
#include <algorithm>
#include <stdexcept>

namespace
{
    using namespace key_der;
    constexpr size_t limit = 16 * 1024 * 1024;
    constexpr unsigned iterations = 210000;
    Bytes pbes2() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 5, 13}); }
    Bytes pbkdf2() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 5, 12}); }
    Bytes hmac_sha256() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 9}); }
    Bytes hmac_sha1() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 7}); }
    Bytes data_oid() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1}); }
    Bytes encrypted_data_oid() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 6}); }
    Bytes bag_oid(unsigned char n) { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 12, 10, 1, n}); }
    Bytes x509_oid() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 22, 1}); }
    Bytes local_id_oid() { return oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 21}); }
    View input(const unsigned char *p, size_t n, size_t max = limit)
    {
        require(p && n && n <= max);
        return {p, n};
    }
    View password(const unsigned char *p, size_t n)
    {
        require((p || !n) && n <= 1024);
        static const unsigned char empty = 0;
        return {p ? p : &empty, n};
    }
    void null_or_absent(Reader &r)
    {
        if (!r.empty())
            require(r.take(5).size == 0);
        r.end();
    }
    unsigned count(View v)
    {
        auto n = number(v);
        require(n >= 1 && n <= 1000000);
        return static_cast<unsigned>(n);
    }
    Bytes random(size_t size)
    {
        Bytes v(size);
        CryptoPP::AutoSeededRandomPool rng;
        rng.GenerateBlock(v.data(), v.size());
        return v;
    }
    void copy(View v, unsigned char **out, size_t *size)
    {
        auto p = pqc::allocate(v.size ? v.size : 1);
        if (!p)
            throw std::bad_alloc();
        if (v.size)
            std::memcpy(p.get(), v.data, v.size);
        *out = p.release();
        *size = v.size;
    }
    template <class F>
    int operation(F action)
    {
        try
        {
            action();
            return HCPABE_SUCCESS;
        }
        catch (const std::bad_alloc &)
        {
            return HCPABE_ERR_MEMORY;
        }
        catch (const std::domain_error &)
        {
            return HCPABE_ERR_UNSUPPORTED_FORMAT;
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
    Bytes pbe_encrypt(View plaintext, View pass)
    {
        auto salt = random(16), iv = random(16);
        CryptoPP::SecByteBlock key(32);
        CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA256>().DeriveKey(key.data(), key.size(), 0, pass.data, pass.size, salt.data(), salt.size(), iterations);
        auto cipher = plaintext.bytes();
        const auto pad = 16 - cipher.size() % 16;
        cipher.insert(cipher.end(), pad, static_cast<unsigned char>(pad));
        CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption enc;
        enc.SetKeyWithIV(key.data(), key.size(), iv.data());
        enc.ProcessData(cipher.data(), cipher.data(), cipher.size());
        auto kdf = seq({pbkdf2(), seq({wrap(4, salt), integer(iterations), seq({hmac_sha256(), wrap(5, Bytes{})})})});
        auto encryption = seq({oid({0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 42}), wrap(4, iv)});
        return seq({seq({pbes2(), seq({kdf, encryption})}), wrap(4, cipher)});
    }
    Bytes pbe_decrypt(View encoded, View pass)
    {
        Reader root(sequence(encoded));
        auto aid = root.take(0x30);
        auto cipher = root.take(4);
        root.end();
        Reader alg(aid);
        require(is_oid(alg.take(6), pbes2()));
        auto params = alg.take(0x30);
        alg.end();
        Reader p(params);
        Reader kdf(p.take(0x30));
        require(is_oid(kdf.take(6), pbkdf2()));
        Reader derivation(kdf.take(0x30));
        kdf.end();
        auto salt = derivation.take(4);
        require(salt.size >= 8 && salt.size <= 64);
        auto rounds = count(derivation.take(2));
        uint64_t requested = 0;
        if (!derivation.empty() && derivation.peek() == 2)
        {
            requested = number(derivation.take(2));
            require(requested>=1 && requested<=32);
        }
        bool sha256_prf = false;
        if (!derivation.empty())
        {
            Reader prf(derivation.take(0x30));
            auto id = prf.take(6);
            sha256_prf = is_oid(id, hmac_sha256());
            require(sha256_prf || is_oid(id, hmac_sha1()));
            null_or_absent(prf);
        }
        derivation.end();
        Reader enc(p.take(0x30));
        p.end();
        auto id = enc.take(6);
        size_t keysize = 0;
        if (is_oid(id, oid({0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 2})))
            keysize = 16;
        if (is_oid(id, oid({0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 22})))
            keysize = 24;
        if (is_oid(id, oid({0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 42})))
            keysize = 32;
        require(keysize && (!requested || requested == keysize));
        auto iv = enc.take(4);
        enc.end();
        require(iv.size == 16 && cipher.size && cipher.size <= limit && cipher.size % 16 == 0);
        CryptoPP::SecByteBlock key(keysize);
        if (sha256_prf)
            CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA256>().DeriveKey(key.data(), key.size(), 0, pass.data, pass.size, salt.data, salt.size, rounds);
        else
            CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA1>().DeriveKey(key.data(), key.size(), 0, pass.data, pass.size, salt.data, salt.size, rounds);
        auto plain = cipher.bytes();
        CryptoPP::CBC_Mode<CryptoPP::AES>::Decryption dec;
        dec.SetKeyWithIV(key.data(), key.size(), iv.data);
        dec.ProcessData(plain.data(), plain.data(), plain.size());
        const size_t pad = plain.back();
        unsigned bad = (pad == 0 || pad > 16);
        for (size_t i = 0; i < 16; ++i)
            bad |= static_cast<unsigned>(i < pad && plain[plain.size() - 1 - i] != pad);
        require(!bad);
        plain.resize(plain.size() - pad);
        return plain;
    }
    Bytes content_info(View safe) { return seq({data_oid(), wrap(0xa0, wrap(4, safe))}); }
    View content_data(View info)
    {
        Reader r(sequence(info));
        require(is_oid(r.take(6), data_oid()));
        auto content = r.take(0xa0);
        r.end();
        Reader value(content);
        auto result = value.take(4);
        value.end();
        return result;
    }
    struct Cert
    {
        pqcert_information value{};
        ~Cert() { pqcert_information_free(&value); }
        void load(View v) { require(v.size <= 1024 * 1024 && pqcert_inspect(v.data, v.size, &value) == PQPDF_OK); }
    };
    bool matches(const HCPABESignatureKey &key, View cert)
    {
        Cert info;
        info.load(cert);
        const auto &pk = signature_keys::public_key(key);
        return info.value.algorithm == signature_keys::algorithm(key) && equal({info.value.public_key.data, info.value.public_key.len}, {pk.data(), pk.size()});
    }
    void attributes(Reader &r)
    {
        if (r.empty())
            return;
        Reader attrs(r.take(0x31));
        size_t count = 0;
        Bytes previous;
        while (!attrs.empty())
        {
            require(++count <= 32);
            auto n = attrs.next();
            require(n.tag == 0x30);
            auto encoded = n.encoded.bytes();
            require(previous.empty() || previous < encoded);
            previous = std::move(encoded);
            Reader a(n.value);
            a.take(6);
            Reader values(a.take(0x31));
            a.end();
            size_t value_count = 0;
            Bytes prev;
            while (!values.empty())
            {
                require(++value_count <= 32);
                auto value = values.next().encoded.bytes();
                require(prev.empty() || prev < value);
                prev = std::move(value);
            }
            require(value_count != 0);
        }
        r.end();
    }
}

extern "C"
{
    int digital_signature_export_pkcs8(const HCPABESignatureKey *key, const unsigned char *pass, size_t pass_len,
                                       int encrypted, unsigned char **out, size_t *size)
    {
        if (!pqc::output(out, size) || !key || (encrypted != 0 && encrypted != 1))
            return HCPABE_ERR_INVALID_PARAM;
        return operation([&]
                         {
        auto pw=password(pass,pass_len); require(encrypted || !pass_len);
        auto plain=signature_keys::pkcs8_encode(*key);
        if(encrypted) { auto value=pbe_encrypt({plain.data(),plain.size()},pw); copy(view(value),out,size); }
        else copy({plain.data(),plain.size()},out,size); });
    }
    int digital_signature_import_pkcs8(const unsigned char *data, size_t size, const unsigned char *pass, size_t pass_len,
                                       HCPABESignatureKey **out)
    {
        if (!out)
            return HCPABE_ERR_INVALID_PARAM;
        *out = nullptr;
        return operation([&]
                         {
        auto encoded=input(data,size,32768), pw=password(pass,pass_len); Reader root(sequence(encoded));
        signature_keys::Key key(nullptr,digital_signature_key_free);
        if(root.peek()==2) { require(!pass_len); key=signature_keys::pkcs8_decode(data,size); }
        else { auto plain=pbe_decrypt(encoded,pw); key=signature_keys::pkcs8_decode(plain.data(),plain.size()); }
        *out=key.release(); });
    }
    int digital_signature_export_pkcs12(const HCPABESignatureKey *key, const unsigned char *certificate, size_t cert_len,
                                        const unsigned char *const *chain, const size_t *lengths, size_t chain_count, const unsigned char *pass, size_t pass_len,
                                        unsigned char **out, size_t *size)
    {
        return digital_signature_export_pkcs12_with_mac_iterations(key,certificate,cert_len,chain,lengths,chain_count,
            pass,pass_len,600000,out,size);
    }
    int digital_signature_export_pkcs12_with_mac_iterations(const HCPABESignatureKey *key, const unsigned char *certificate, size_t cert_len,
        const unsigned char *const *chain, const size_t *lengths, size_t chain_count, const unsigned char *pass, size_t pass_len,
        uint32_t mac_iterations,unsigned char **out,size_t *size)
    {
        if (!pqc::output(out, size) || !key)
            return HCPABE_ERR_INVALID_PARAM;
        return operation([&]
                         {
        auto pw=password(pass,pass_len),cert=input(certificate,cert_len,1024*1024);
        require(mac_iterations>=1 && mac_iterations<=1000000);
        require(chain_count<=16 && (!chain_count || (chain && lengths)) && matches(*key,cert));
        Bytes local_id(32); CryptoPP::SHA256().CalculateDigest(local_id.data(),cert.data,cert.size);
        auto attr=wrap(0x31,seq({local_id_oid(),wrap(0x31,wrap(4,local_id))}));
        auto plain=signature_keys::pkcs8_encode(*key); auto protected_key=pbe_encrypt({plain.data(),plain.size()},pw);
        auto bags=seq({bag_oid(2),wrap(0xa0,protected_key),attr});
        std::vector<Bytes> seen_certificates;
        auto add_certificate=[&](View c,bool leaf) {
            Cert info; info.load(c);
            for(const auto &old:seen_certificates) require(!equal(view(old),c));
            if(!leaf) require(!matches(*key,c));
            seen_certificates.push_back(c.bytes());
            auto bag=seq({bag_oid(3),wrap(0xa0,seq({x509_oid(),wrap(0xa0,wrap(4,c))})),leaf ? attr : Bytes{}});
            bags.insert(bags.end(),bag.begin(),bag.end());
        };
        add_certificate(cert,true);
        for(size_t i=0;i<chain_count;++i) add_certificate(input(chain[i],lengths[i],1024*1024),false);
        require(bags.size()<limit/2);
        auto safe_contents=wrap(0x30,bags), info=content_info(view(safe_contents));
        auto safe=seq({info}); auto mac_data=pfx_mac::create(view(safe),pw,mac_iterations);
        auto pfx=seq({integer(3),content_info(view(safe)),mac_data}); copy(view(pfx),out,size); });
    }
    int digital_signature_import_pkcs12(const unsigned char *data, size_t size, const unsigned char *pass, size_t pass_len,
                                        HCPABESignatureKey **key, unsigned char **certificate, size_t *cert_len, unsigned char **chain, size_t *chain_len)
    {
        if (!key)
            return HCPABE_ERR_INVALID_PARAM;
        *key = nullptr;
        if (!pqc::outputs(certificate, cert_len, chain, chain_len) ||
            reinterpret_cast<void *>(key) == reinterpret_cast<void *>(certificate) ||
            reinterpret_cast<void *>(key) == reinterpret_cast<void *>(chain) ||
            reinterpret_cast<void *>(key) == reinterpret_cast<void *>(cert_len) ||
            reinterpret_cast<void *>(key) == reinterpret_cast<void *>(chain_len) ||
            reinterpret_cast<void *>(certificate) == reinterpret_cast<void *>(cert_len) ||
            reinterpret_cast<void *>(certificate) == reinterpret_cast<void *>(chain_len) ||
            reinterpret_cast<void *>(chain) == reinterpret_cast<void *>(cert_len) ||
            reinterpret_cast<void *>(chain) == reinterpret_cast<void *>(chain_len))
            return HCPABE_ERR_INVALID_PARAM;
        return operation([&]
                         {
        auto encoded=input(data,size),pw=password(pass,pass_len);
        Reader pfx(sequence(encoded)); require(number(pfx.take(2))==3);
        auto auth_info=pfx.next(); require(auth_info.tag==0x30); auto safe=content_data(auth_info.encoded);
        auto mac_data=pfx.next(); require(mac_data.tag==0x30); pfx.end();
        // Authenticate before decrypting or importing any key, including legacy PFX.
        pfx_mac::verify(safe,pw,mac_data.encoded);
        Reader authenticated(sequence(safe)); signature_keys::Key imported(nullptr,digital_signature_key_free);
        std::vector<Bytes> certs; size_t safe_count=0,bag_count=0;
        while(!authenticated.empty()) {
            require(++safe_count<=32); Reader ci(authenticated.take(0x30)); auto kind=ci.take(6); auto content=ci.take(0xa0); ci.end();
            Bytes clear; View contents{};
            if(is_oid(kind,data_oid())) { Reader v(content); contents=v.take(4); v.end(); }
            else {
                require(is_oid(kind,encrypted_data_oid())); Reader ed(sequence(content)); require(number(ed.take(2))==0);
                Reader eci(ed.take(0x30)); ed.end(); require(is_oid(eci.take(6),data_oid()));
                auto aid=eci.next(); require(aid.tag==0x30); auto ciphertext=eci.take(0x80); eci.end();
                auto encrypted=seq({aid.encoded.bytes(),wrap(4,ciphertext)}); clear=pbe_decrypt(view(encrypted),pw); contents=view(clear);
            }
            Reader bags(sequence(contents));
            while(!bags.empty()) {
                require(++bag_count<=64); Reader bag(bags.take(0x30)); auto type=bag.take(6); auto value=bag.take(0xa0); attributes(bag);
                if(is_oid(type,bag_oid(1)) || is_oid(type,bag_oid(2))) {
                    require(!imported);
                    if(is_oid(type,bag_oid(1))) imported=signature_keys::pkcs8_decode(value.data,value.size);
                    else { auto plain=pbe_decrypt(value,pw); imported=signature_keys::pkcs8_decode(plain.data(),plain.size()); }
                } else {
                    require(is_oid(type,bag_oid(3)) && certs.size()<17); Reader cb(sequence(value)); require(is_oid(cb.take(6),x509_oid()));
                    Reader cv(cb.take(0xa0)); cb.end(); auto cert=cv.take(4); cv.end(); Cert info; info.load(cert);
                    for(const auto &old:certs) {
                        require(!equal(view(old),cert));
                    }
                    certs.push_back(cert.bytes());
                }
            }
        }
        require(bool(imported) && !certs.empty()); size_t leaf=certs.size();
        for(size_t i=0;i<certs.size();++i) if(matches(*imported,view(certs[i]))) { require(leaf==certs.size()); leaf=i; }
        require(leaf<certs.size()); Bytes chain_body;
        for(size_t i=0;i<certs.size();++i) if(i!=leaf) chain_body.insert(chain_body.end(),certs[i].begin(),certs[i].end());
        auto chain_der=wrap(0x30,chain_body);
        // Allocate all outputs before transferring ownership.
        auto leaf_copy=pqc::allocate(certs[leaf].size()),chain_copy=pqc::allocate(chain_der.size());
        if(!leaf_copy || !chain_copy) throw std::bad_alloc();
        std::memcpy(leaf_copy.get(),certs[leaf].data(),certs[leaf].size()); std::memcpy(chain_copy.get(),chain_der.data(),chain_der.size());
        *cert_len=certs[leaf].size(); *chain_len=chain_der.size(); *certificate=leaf_copy.release(); *chain=chain_copy.release(); *key=imported.release(); });
    }
}
