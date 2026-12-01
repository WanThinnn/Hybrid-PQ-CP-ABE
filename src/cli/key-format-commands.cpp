// SPDX-License-Identifier: Apache-2.0
#include "signature-commands.h"
#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"
#include <cryptopp/secblock.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

namespace hcpabe_cli {
namespace {
using Bytes=std::vector<unsigned char,CryptoPP::AllocatorWithCleanup<unsigned char>>;
using Key=std::unique_ptr<HCPABESignatureKey,decltype(&digital_signature_key_free)>;
struct Output {
    unsigned char *data=nullptr; size_t size=0;
    ~Output() { if(data) { CryptoPP::SecureWipeBuffer(data,size); freeBuffer(data); } }
};
void checked(int code) { if(code) throw std::runtime_error(getErrorMessage(code)); }
Bytes read(const std::string &path,size_t maximum=16*1024*1024) {
    std::ifstream file(std::filesystem::u8path(path),std::ios::binary|std::ios::ate);
    if(!file) throw std::runtime_error("Cannot read file: "+path);
    auto size=file.tellg();
    if(size<0 || static_cast<uint64_t>(size)>maximum) throw std::runtime_error("Input exceeds size limit: "+path);
    Bytes bytes(static_cast<size_t>(size)); file.seekg(0);
    if(!bytes.empty() && !file.read(reinterpret_cast<char *>(bytes.data()),static_cast<std::streamsize>(bytes.size())))
        throw std::runtime_error("Cannot read file: "+path);
    return bytes;
}
Key load(const std::string &path) {
    auto bytes=read(path,16384); HCPABESignatureKey *raw=nullptr;
    checked(digital_signature_import_key(bytes.data(),bytes.size(),&raw)); return Key(raw,digital_signature_key_free);
}
Bytes readPasswordFile(const std::string &path) {
    std::ifstream file(std::filesystem::u8path(path),std::ios::binary);
    if(!file) throw std::runtime_error("Cannot read password file: "+path);
    Bytes password;
    char value;
    while(file.get(value)) {
        if(value=='\n') {
            if(!password.empty() && password.back()=='\r') password.pop_back();
            if(password.size()>1024) throw std::invalid_argument("Password exceeds 1024 bytes");
            return password;
        }
        if(password.size()>=1025) throw std::invalid_argument("Password exceeds 1024 bytes");
        password.push_back(static_cast<unsigned char>(value));
    }
    if(file.bad()) throw std::runtime_error("Cannot read password file: "+path);
    if(password.size()>1024) throw std::invalid_argument("Password exceeds 1024 bytes");
    return password;
}
struct Chain {
    std::vector<Bytes> values;
    std::vector<const unsigned char *> pointers;
    std::vector<size_t> lengths;
    explicit Chain(const std::vector<std::string> &paths,size_t maximum) {
        if(paths.size()>maximum) throw std::invalid_argument("Too many certificate/CRL files");
        for(const auto &path:paths) values.push_back(path=="-" ? Bytes{} : read(path));
        for(const auto &value:values) { pointers.push_back(value.empty() ? nullptr : value.data()); lengths.push_back(value.size()); }
    }
};
// Exclusive creation and rollback of this command's outputs. Never overwrite.
void write(const std::vector<std::string> &paths,const std::vector<Output *> &values) {
    if(paths.size()!=values.size()) throw std::invalid_argument("Output count mismatch");
    std::vector<std::filesystem::path> created;
    try {
        for(size_t i=0;i<paths.size();++i) {
            const auto path=std::filesystem::u8path(paths[i]); std::FILE *file=nullptr;
#ifdef _WIN32
            _wfopen_s(&file,path.c_str(),L"wbx");
#else
            const int descriptor=::open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL,0600);
            if(descriptor>=0) {
                file=::fdopen(descriptor,"wb");
                if(!file) { ::close(descriptor); std::error_code error; std::filesystem::remove(path,error); }
            }
#endif
            if(!file) throw std::runtime_error("Cannot exclusively create file: "+paths[i]);
            try { created.push_back(path); } catch(...) { std::fclose(file); std::error_code ec; std::filesystem::remove(path,ec); throw; }
            const bool ok=std::fwrite(values[i]->data,1,values[i]->size,file)==values[i]->size;
            const bool closed=std::fclose(file)==0;
            if(!ok || !closed) throw std::runtime_error("Cannot write file: "+paths[i]);
        }
    } catch(...) { for(const auto &path:created) { std::error_code ec; std::filesystem::remove(path,ec); } throw; }
    for(const auto &path:paths) std::cout<<"Wrote "<<path<<'\n';
}
int report(int state) {
    std::cout<<"Revocation: "<<(state==HCPABE_REVOCATION_GOOD ? "GOOD" : state==HCPABE_REVOCATION_REVOKED ? "REVOKED" : "UNKNOWN")<<'\n';
    return state==HCPABE_REVOCATION_GOOD ? 0 : state==HCPABE_REVOCATION_REVOKED ? 3 : 2;
}
}
int runKeyFormatCommand(int argc,char *argv[]) {
    if(argc<2) return -1;
    const std::string command=argv[1];
    const bool p8_export=command=="signature_export_pkcs8",p8_import=command=="signature_import_pkcs8";
    const bool p12_export=command=="signature_export_pkcs12",p12_import=command=="signature_import_pkcs12";
    const bool crl=command=="certificate_check_crl",chain_check=command=="certificate_verify_chain_crls";
    if(!(p8_export || p8_import || p12_export || p12_import || crl || chain_check)) return -1;
    const char *operands=(p8_export || p8_import) ? "<input-key> <output-key>" :
        p12_export ? "<private-key> <certificate> <output.p12>" :
        p12_import ? "<input.p12> <private-key> <certificate> <chain.der>" :
        crl ? "<certificate> <issuer> <crl>" : "<leaf> <anchor>";
    auto usage=[&] { std::cout<<"Usage: pq-cp-abe "<<command<<' '<<operands
        <<"\n  --password-file FILE  First UTF-8 line, excluding LF/CRLF; required for PKCS#12"
        <<"\n  --mac-iterations N    PFX export PBMAC1 iterations, 1..1000000 (default 600000)"
        <<"\n  --intermediate FILE   Repeat in leaf-to-root order (PFX export / chain check)"
        <<"\n  --crl FILE            Repeat per non-anchor edge; '-' means missing"
        <<"\n  --at UNIX             Explicit CRL verification time\n"; };
    try {
        std::vector<std::string> args,intermediates,crls; std::string pass_file; bool has_pass=false;
        uint64_t at=static_cast<uint64_t>(std::time(nullptr)); bool has_at=false;
        uint32_t mac_iterations=600000; bool has_mac_iterations=false;
        for(int i=2;i<argc;++i) {
            std::string arg=argv[i];
            if(arg=="--help" || arg=="-h") { usage(); return 0; }
            if(arg=="--") { while(++i<argc) args.push_back(argv[i]); break; }
            if(arg=="--password-file" || arg=="--intermediate" || arg=="--crl" || arg=="--at" || arg=="--mac-iterations") {
                if(++i>=argc) throw std::invalid_argument("Missing option value: "+arg);
                const std::string value=argv[i];
                if(arg=="--password-file") { if(has_pass) throw std::invalid_argument("Duplicate --password-file"); has_pass=true; pass_file=value; }
                else if(arg=="--intermediate") intermediates.push_back(value);
                else if(arg=="--crl") crls.push_back(value);
                else if(arg=="--mac-iterations") {
                    if(has_mac_iterations || value.empty() || value.find_first_not_of("0123456789")!=std::string::npos)
                        throw std::invalid_argument("Invalid --mac-iterations");
                    const auto parsed=std::stoull(value);
                    if(parsed<1 || parsed>1000000) throw std::invalid_argument("--mac-iterations must be in 1..1000000");
                    mac_iterations=static_cast<uint32_t>(parsed); has_mac_iterations=true;
                }
                else {
                    if(has_at || value.empty() || value.find_first_not_of("0123456789")!=std::string::npos) throw std::invalid_argument("Invalid --at");
                    has_at=true; size_t used=0; at=std::stoull(value,&used); if(used!=value.size()) throw std::invalid_argument("Invalid --at");
                }
            } else if(arg.rfind("--",0)==0) throw std::invalid_argument("Unknown option: "+arg);
            else args.push_back(arg);
        }
        const size_t expected=p12_import ? 4 : (p12_export || crl) ? 3 : 2;
        if(args.size()!=expected) { usage(); return 1; }
        if((has_pass && (crl || chain_check)) || (has_at && !(crl || chain_check)) ||
           (has_mac_iterations && !p12_export) ||
           (!intermediates.empty() && !(p12_export || chain_check)) || (!crls.empty() && !chain_check))
            throw std::invalid_argument("Option is not applicable to this command");
        if((p12_export || p12_import) && !has_pass) throw std::invalid_argument("PKCS#12 requires --password-file (empty file allowed)");
        Bytes pass=has_pass ? readPasswordFile(pass_file) : Bytes{};
        if(crl || chain_check) {
            auto leaf=read(args[0]),issuer=read(args[1]); int state=HCPABE_REVOCATION_UNKNOWN;
            if(crl) { auto list=read(args[2]); checked(signature_certificate_check_crl(leaf.data(),leaf.size(),issuer.data(),issuer.size(),list.data(),list.size(),at,&state)); }
            else { Chain chain(intermediates,16),lists(crls,17);
                checked(signature_certificate_verify_chain_with_crls(leaf.data(),leaf.size(),chain.pointers.data(),chain.lengths.data(),chain.values.size(),
                    issuer.data(),issuer.size(),lists.pointers.data(),lists.lengths.data(),lists.values.size(),at,&state)); }
            return report(state);
        }
        Output output;
        if(p8_export || p12_export) {
            auto key=load(args[0]);
            if(p8_export) { checked(digital_signature_export_pkcs8(key.get(),pass.data(),pass.size(),has_pass,&output.data,&output.size)); write({args[1]},{&output}); }
            else { auto cert=read(args[1]); Chain chain(intermediates,16);
                checked(digital_signature_export_pkcs12_with_mac_iterations(key.get(),cert.data(),cert.size(),chain.pointers.data(),chain.lengths.data(),chain.values.size(),pass.data(),pass.size(),mac_iterations,&output.data,&output.size));
                write({args[2]},{&output}); }
        } else {
            auto encoded=read(args[0]); HCPABESignatureKey *raw=nullptr; Output leaf,chain;
            int code=p8_import ? digital_signature_import_pkcs8(encoded.data(),encoded.size(),pass.data(),pass.size(),&raw) :
                digital_signature_import_pkcs12(encoded.data(),encoded.size(),pass.data(),pass.size(),&raw,&leaf.data,&leaf.size,&chain.data,&chain.size);
            Key key(raw,digital_signature_key_free); checked(code);
            checked(digital_signature_export_key(key.get(),&output.data,&output.size));
            if(p8_import) write({args[1]},{&output});
            else write({args[1],args[2],args[3]},{&output,&leaf,&chain});
        }
        return 0;
    } catch(const std::exception &e) { std::cerr<<"pq-cp-abe: "<<e.what()<<'\n'; return 1; }
}
}
