// SPDX-License-Identifier: Apache-2.0
// Focused harness: real SDK key/container code and the existing certificate bridge.
#include "hybrid_pq_cp_abe/composite-signature.h"
#include "pqc-underskrift/pqc_underskrift_ffi.h"
#include "../../src/security/pki/pfx-mac-internal.h"
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>

// The focused executable omits the unrelated ABE facade containing freeBuffer.
// SDK byte outputs use malloc, so this preserves its allocation contract.
extern "C" void freeBuffer(unsigned char *p) { std::free(p); }
namespace {
using namespace key_der;
struct Buffer {
    unsigned char *data=nullptr; size_t size=0;
    ~Buffer() { if(data) { CryptoPP::SecureWipeBuffer(data,size); freeBuffer(data); } }
};
struct BridgeBuffer { pqpdf_buffer value{}; ~BridgeBuffer() { pqpdf_buffer_free(&value); } };
void check(int status) { if(status) throw std::runtime_error("SDK/bridge status "+std::to_string(status)); }
Bytes read(const char *name) {
    std::ifstream in(std::filesystem::u8path(name),std::ios::binary);
    if(!in) throw std::runtime_error("Cannot read input");
    return Bytes(std::istreambuf_iterator<char>(in),std::istreambuf_iterator<char>());
}
void write(const std::filesystem::path &path,const unsigned char *p,size_t n) {
    std::ofstream out(path,std::ios::binary); out.write(reinterpret_cast<const char *>(p),static_cast<std::streamsize>(n));
    if(!out) throw std::runtime_error("Cannot write output");
}
void verify_mac(View pfx,View password) {
    Reader outer(sequence(pfx)); require(number(outer.take(2))==3);
    Reader info(outer.take(0x30)); info.take(6); Reader content(info.take(0xa0)); info.end();
    auto safe=content.take(4); content.end(); auto mac=outer.next(); outer.end(); require(mac.tag==0x30);
    pfx_mac::verify(safe,password,mac.encoded);
}
}
int main(int argc,char *argv[]) {
    try {
        if(argc<4) throw std::runtime_error("Usage: pfx-test verify-mac|export|import PATH PASSWORD_FILE [OUTPUT_DIR]");
        const std::string command=argv[1]; auto password=read(argv[3]);
        if(command=="verify-mac") { auto data=read(argv[2]); verify_mac(view(data),view(password)); return 0; }
        using Key=std::unique_ptr<HCPABESignatureKey,decltype(&digital_signature_key_free)>;
        if(command=="export") {
            const auto dir=std::filesystem::u8path(argv[2]); std::filesystem::create_directories(dir);
            Buffer public_key; HCPABESignatureKey *raw=nullptr;
            check(digital_signature_generate_keypair(65,&public_key.data,&public_key.size,&raw)); Key key(raw,digital_signature_key_free);
            BridgeBuffer tbs,certificate; const unsigned char serial[]={1}; const char subject[]="CN=PBMAC1 Interop";
            auto now=static_cast<uint64_t>(std::time(nullptr));
            check(pqcert_prepare(public_key.data,public_key.size,65,reinterpret_cast<const unsigned char *>(subject),sizeof(subject)-1,
                serial,sizeof(serial),now-60,now+86400,0,nullptr,0,65,&tbs.value));
            Buffer signature; check(digital_signature_sign(key.get(),tbs.value.data,tbs.value.len,nullptr,0,&signature.data,&signature.size));
            check(pqcert_finalize(tbs.value.data,tbs.value.len,signature.data,signature.size,&certificate.value));
            Buffer encoded,pfx,custom;
            check(digital_signature_export_key(key.get(),&encoded.data,&encoded.size));
            check(digital_signature_export_pkcs12(key.get(),certificate.value.data,certificate.value.len,nullptr,nullptr,0,
                password.data(),password.size(),&pfx.data,&pfx.size));
            check(digital_signature_export_pkcs12_with_mac_iterations(key.get(),certificate.value.data,certificate.value.len,nullptr,nullptr,0,
                password.data(),password.size(),700000,&custom.data,&custom.size));
            write(dir/"key.der",encoded.data,encoded.size); write(dir/"cert.der",certificate.value.data,certificate.value.len);
            write(dir/"sdk.p12",pfx.data,pfx.size); write(dir/"sdk-custom.p12",custom.data,custom.size); return 0;
        }
        if(command=="import" && argc==5) {
            auto data=read(argv[2]); HCPABESignatureKey *raw=nullptr; Buffer cert,chain,encoded;
            check(digital_signature_import_pkcs12(data.data(),data.size(),password.data(),password.size(),&raw,&cert.data,&cert.size,&chain.data,&chain.size));
            Key key(raw,digital_signature_key_free); check(digital_signature_export_key(key.get(),&encoded.data,&encoded.size));
            auto dir=std::filesystem::u8path(argv[4]); std::filesystem::create_directories(dir);
            write(dir/"key.der",encoded.data,encoded.size); write(dir/"cert.der",cert.data,cert.size); return 0;
        }
        throw std::runtime_error("Unknown command or argument count");
    } catch(const std::exception &e) { std::cerr<<e.what()<<'\n'; return 1; }
}
