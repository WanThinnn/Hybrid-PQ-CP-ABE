// SPDX-License-Identifier: Apache-2.0
// Independent V1 wire construction; V2/V3 use the retained public writers.
#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"
#include "hybrid_pq_cp_abe/pdf-signature.h"
#include <cryptopp/sha3.h>
#include <cryptopp/base64.h>
#include <cryptopp/filters.h>
#include <cstring>
#include <cstdlib>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <stdexcept>
#include <vector>

struct Buffer {
    unsigned char *p=nullptr; size_t n=0;
    ~Buffer(){freeBuffer(p);}
};
void require(bool value){if(!value)throw std::runtime_error("legacy acceptance failed");}
void ok(int status){if(status)throw std::runtime_error(getErrorMessage(status));}
void rejected(int status,const Buffer &b){require(status!=0 && !b.p && !b.n);}
void same(const Buffer &b,const std::vector<unsigned char> &v){require(b.n==v.size() && !std::memcmp(b.p,v.data(),b.n));}
void append32(std::vector<unsigned char> &v,size_t n){for(int i=0;i<4;++i)v.push_back(static_cast<unsigned char>(n>>(8*i)));}
std::string decode(const Buffer &b){std::string v;CryptoPP::StringSource(b.p,b.n,true,new CryptoPP::Base64Decoder(new CryptoPP::StringSink(v)));return v;}

void v1(const Buffer &pk,const std::vector<unsigned char> &payload,Buffer &ct){
    // Matches the historical little-endian V1: version, IV, u64 ABE length,
    // encapsulated random integer, AES-GCM ciphertext/tag. Header is AAD.
    const unsigned char seed[]={1,2,3,4,5,6,7,8}; // TEST MATERIAL ONLY
    const unsigned char iv[12]={};
    Buffer encapsulated,encrypted;
    ok(ac17_encapsulate_key(pk.p,pk.n,"admin and it",seed,sizeof(seed),&encapsulated.p,&encapsulated.n));
    std::vector<unsigned char> header{1};header.insert(header.end(),iv,iv+12);
    for(int i=0;i<8;++i)header.push_back(static_cast<unsigned char>(uint64_t(encapsulated.n)>>(8*i)));
    header.insert(header.end(),encapsulated.p,encapsulated.p+encapsulated.n);
    unsigned char aes[32];CryptoPP::SHA3_256().CalculateDigest(aes,seed,sizeof(seed));
    ok(aes_gcm_encrypt(aes,sizeof(aes),iv,sizeof(iv),payload.data(),payload.size(),header.data(),header.size(),&encrypted.p,&encrypted.n));
    header.insert(header.end(),encrypted.p,encrypted.p+encrypted.n);
    ct.n=header.size();ct.p=static_cast<unsigned char*>(std::malloc(ct.n));require(ct.p!=nullptr);
    std::memcpy(ct.p,header.data(),ct.n);
}

int main(int argc,char **argv){try{
    require(argc==3);std::ifstream f(argv[1],std::ios::binary);
#ifdef _WIN32
    require(_putenv_s("HCPABE_COVERCRYPT_CONFIG",argv[2])==0);
    require(_putenv_s("HCPABE_COVERCRYPT_MODE","hybridized")==0);
#else
    require(setenv("HCPABE_COVERCRYPT_CONFIG",argv[2],1)==0);
    require(setenv("HCPABE_COVERCRYPT_MODE","hybridized",1)==0);
#endif
    std::vector<unsigned char> pdf((std::istreambuf_iterator<char>(f)),{});require(!pdf.empty());
    Buffer signing_pk,cert;HCPABESignatureKey *key=nullptr;
    ok(digital_signature_generate_keypair(44,&signing_pk.p,&signing_pk.n,&key));
    struct KeyCleanup{HCPABESignatureKey *k;~KeyCleanup(){composite_signature_key_free(k);}} cleanup{key};
    const uint64_t now=static_cast<uint64_t>(std::time(nullptr));
    ok(signature_certificate_issue(key,44,signing_pk.p,signing_pk.n,"CN=Legacy migration test",now-60,now+3600,0,nullptr,0,&cert.p,&cert.n));
    for(CPABEScheme scheme:{CPABE_SCHEME_AC17,CPABE_SCHEME_TKN20,CPABE_SCHEME_COVERCRYPT}){
        Buffer pk,msk,verify,sign,user,denied;
        ok(hybrid_cpabe_setupBuffer_with_ml_dsa(&pk.p,&pk.n,&msk.p,&msk.n,&verify.p,&verify.n,&sign.p,&sign.n,scheme,87));
        ok(hybrid_cpabe_genkeyBuffer_with_scheme(msk.p,msk.n,"admin it",&user.p,&user.n,scheme));
        ok(hybrid_cpabe_genkeyBuffer_with_scheme(msk.p,msk.n,"admin",&denied.p,&denied.n,scheme));
        for(int version:{1,2,3}){
            if(version==1 && scheme!=CPABE_SCHEME_AC17)continue;
            Buffer ct,unsigned_ct;
            if(version==1){
                std::vector<unsigned char> body;append32(body,12);
                const char *policy="admin and it";body.insert(body.end(),policy,policy+12);body.insert(body.end(),pdf.begin(),pdf.end());
                const auto raw=decode(sign);Buffer signature;
                ok(ml_dsa_sign(87,body.data(),body.size(),reinterpret_cast<const unsigned char*>(raw.data()),raw.size(),&signature.p,&signature.n));
                std::vector<unsigned char> payload;append32(payload,signature.n);
                payload.insert(payload.end(),signature.p,signature.p+signature.n);payload.insert(payload.end(),body.begin(),body.end());
                v1(pk,payload,ct);v1(pk,pdf,unsigned_ct);
            }else if(version==2){
                ok(hybrid_cpabe_encryptBuffer_and_sign_with_scheme(pk.p,pk.n,sign.p,sign.n,pdf.data(),pdf.size(),"admin and it",&ct.p,&ct.n,scheme));
                ok(hybrid_cpabe_encryptBuffer_with_scheme(pk.p,pk.n,pdf.data(),pdf.size(),"admin and it",&unsigned_ct.p,&unsigned_ct.n,scheme));
            }else{
                ok(hybrid_cpabe_encryptBuffer_and_sign_with_params(pk.p,pk.n,sign.p,sign.n,pdf.data(),pdf.size(),"admin and it",&ct.p,&ct.n,scheme,256,87));
                ok(hybrid_cpabe_encryptBuffer_with_params(pk.p,pk.n,pdf.data(),pdf.size(),"admin and it",&unsigned_ct.p,&unsigned_ct.n,scheme,256));
            }
            require(ct.p[0]==version);Buffer plain,verified,migrated;
            ok(hybrid_cpabe_decryptBuffer(user.p,user.n,unsigned_ct.p,unsigned_ct.n,&plain.p,&plain.n));same(plain,pdf);
            ok(hybrid_cpabe_decryptBuffer_and_verify(user.p,user.n,verify.p,verify.n,ct.p,ct.n,&verified.p,&verified.n));same(verified,pdf);
            ok(hybrid_cpabe_updateBuffer_signature_document_from_ciphertext(HCPABE_DOCUMENT_PDF,key,cert.p,cert.n,user.p,user.n,verify.p,verify.n,ct.p,ct.n,&migrated.p,&migrated.n));
            int algorithm=-1;ok(pdf_signature_verify(migrated.p,migrated.n,0,cert.p,cert.n,now,1,&algorithm));require(algorithm==44);
            Buffer fail;
            rejected(hybrid_cpabe_decryptBuffer_and_verify(denied.p,denied.n,verify.p,verify.n,ct.p,ct.n,&fail.p,&fail.n),fail);
            rejected(hybrid_cpabe_updateBuffer_signature_document_from_ciphertext(HCPABE_DOCUMENT_PDF,key,cert.p,cert.n,user.p,user.n,verify.p,verify.n,unsigned_ct.p,unsigned_ct.n,&fail.p,&fail.n),fail);
            std::vector<unsigned char> wrong(verify.p,verify.p+verify.n);wrong[wrong.size()/2]^=1;
            rejected(hybrid_cpabe_decryptBuffer_and_verify(user.p,user.n,wrong.data(),wrong.size(),ct.p,ct.n,&fail.p,&fail.n),fail);
            for(size_t length:{size_t(0),size_t(1),size_t(20),ct.n-1})
                rejected(hybrid_cpabe_updateBuffer_signature_document_from_ciphertext(HCPABE_DOCUMENT_PDF,key,cert.p,cert.n,user.p,user.n,verify.p,verify.n,ct.p,length,&fail.p,&fail.n),fail);
            for(size_t pos:{size_t(0),size_t(1),size_t(14),ct.n-1}){
                ct.p[pos]^=0xff;
                rejected(hybrid_cpabe_updateBuffer_signature_document_from_ciphertext(HCPABE_DOCUMENT_PDF,key,cert.p,cert.n,user.p,user.n,verify.p,verify.n,ct.p,ct.n,&fail.p,&fail.n),fail);
                ct.p[pos]^=0xff;
            }
            std::cout<<"PASS scheme="<<scheme<<" V"<<version<<" read/verify/migrate/negative\n";
        }
    }
    return 0;
}catch(const std::exception &e){std::cerr<<e.what()<<'\n';return 1;}}
