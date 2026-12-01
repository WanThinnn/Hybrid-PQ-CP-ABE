// SPDX-License-Identifier: Apache-2.0
#include "../../crypto/pqc-internal.h"
#include "der-internal.h"
#include "pqc-underskrift/pqc_underskrift_ffi.h"
#include <set>
#include <stdexcept>

namespace {
using namespace key_der;
struct Failure { int code; };
void success(int code) { if(code!=HCPABE_SUCCESS) throw Failure{code}; }
template<class F> int operation(F action) {
    try { action(); return HCPABE_SUCCESS; }
    catch(const Failure &e) { return e.code; }
    catch(const std::bad_alloc &) { return HCPABE_ERR_MEMORY; }
    catch(const std::invalid_argument &) { return HCPABE_ERR_UNSUPPORTED_FORMAT; }
    catch(...) { return HCPABE_ERR_CRYPTO_FAILED; }
}
View buffer(const pqpdf_buffer &v) { return {v.data,v.len}; }
struct Certificate {
    pqcert_information info{};
    ~Certificate() { pqcert_information_free(&info); }
    void load(const unsigned char *data,size_t size,uint64_t at) {
        require(data && size && size<=1024*1024);
        require(pqcert_inspect(data,size,&info)==PQPDF_OK);
        if(at<info.not_before || at>info.not_after) throw Failure{HCPABE_ERR_INVALID_KEY};
    }
};
View serial(View v,bool nonzero_required=true) {
    require(v.size && v.size<=21 && !(v.data[0]&128));
    if(v.size>1 && v.data[0]==0) { require(v.data[1]&128); ++v.data; --v.size; }
    require(v.size<=20); bool nonzero=false; for(size_t i=0;i<v.size;++i) nonzero|=v.data[i]!=0;
    require(nonzero || !nonzero_required); return v;
}
struct Extension { View id,value; bool critical; };
Extension extension(Reader &r,std::set<Bytes> &seen) {
    Reader e(r.take(0x30)); auto id=e.take(6); require(seen.insert(id.bytes()).second);
    bool critical=false;
    if(e.peek()==1) { auto flag=e.take(1); require(flag.size==1 && flag.data[0]==0xff); critical=true; }
    auto value=e.take(4); e.end(); return {id,value,critical};
}
bool ext_is(View id,unsigned char n) { return is_oid(id,oid({0x55,0x1d,n})); }
struct Meta { View serial; Bytes ski; bool crl_sign=false; };
Meta metadata(const Certificate &cert) {
    Reader t(sequence(buffer(cert.info.tbs))); Meta result;
    if(t.peek()==0xa0) t.take(0xa0);
    result.serial=serial(t.take(2));
    for(unsigned i=0;i<5;++i) t.next(); // signature, issuer, validity, subject, SPKI
    if(t.empty()) return result;
    Reader extensions(sequence(t.take(0xa3))); t.end(); std::set<Bytes> seen;
    while(!extensions.empty()) {
        auto e=extension(extensions,seen);
        if(ext_is(e.id,15)) {
            Reader bits(e.value); auto value=bits.take(3); bits.end();
            require(value.size>=2 && value.data[0]<=7); result.crl_sign=(value.data[1]&2)!=0;
        } else if(ext_is(e.id,14)) { Reader ski(e.value); result.ski=ski.take(4).bytes(); ski.end(); }
        else if(ext_is(e.id,31)) {
            Reader points(sequence(e.value));
            while(!points.empty()) {
                Reader point(points.take(0x30));
                // Locators need not be fetched. Reason subsets and alternate issuers
                // require scoped/indirect CRL processing, which is not implemented.
                require(!point.empty() && point.peek()==0xa0); point.take(0xa0); point.end();
            }
        }
    }
    return result;
}
uint64_t timestamp(Node node,bool generalized_only=false) {
    require((!generalized_only && node.tag==0x17 && node.value.size==13) || (node.tag==0x18 && node.value.size==15));
    auto v=node.value; require(v.data[v.size-1]=='Z'); size_t pos=0;
    auto digits=[&](unsigned count) { unsigned n=0; while(count--) { auto c=v.data[pos++]; require(c>='0' && c<='9'); n=n*10+c-'0'; } return n; };
    int year=static_cast<int>(digits(node.tag==0x17 ? 2 : 4));
    if(node.tag==0x17) year+=year>=50 ? 1900 : 2000; else if(!generalized_only) require(year>=2050);
    unsigned month=digits(2),day=digits(2),hour=digits(2),minute=digits(2),second=digits(2);
    require(year>=1970 && month>=1 && month<=12 && hour<24 && minute<60 && second<60);
    const unsigned days[]={31,28,31,30,31,30,31,31,30,31,30,31};
    const bool leap=(year%4==0 && (year%100!=0 || year%400==0));
    require(day>=1 && day<=days[month-1]+(month==2 && leap ? 1u : 0u));
    year-=month<=2; const int era=year/400; const unsigned y=static_cast<unsigned>(year-era*400);
    const unsigned doy=(153*(month>2 ? month-3 : month+9)+2)/5+day-1;
    const int64_t epoch=static_cast<int64_t>(era)*146097+y*365+y/4-y/100+doy-719468;
    require(epoch>=0); return static_cast<uint64_t>(epoch)*86400+hour*3600+minute*60+second;
}
int check_crl(const unsigned char *data,size_t size,const unsigned char *issuer,size_t issuer_size,
              const unsigned char *crl,size_t crl_size,uint64_t at) {
    Certificate child,parent; child.load(data,size,at); parent.load(issuer,issuer_size,at);
    auto child_meta=metadata(child), parent_meta=metadata(parent);
    if(!parent.info.is_ca || !parent_meta.crl_sign || !equal(buffer(child.info.issuer),buffer(parent.info.subject)) ||
       child.info.signature_algorithm!=parent.info.algorithm) throw Failure{HCPABE_ERR_INVALID_KEY};
    success(digital_signature_verify(parent.info.algorithm,child.info.tbs.data,child.info.tbs.len,nullptr,0,
        child.info.signature.data,child.info.signature.len,parent.info.public_key.data,parent.info.public_key.len));
    if(!crl_size) { require(!crl); return HCPABE_REVOCATION_UNKNOWN; }
    require(crl && crl_size<=16*1024*1024);
    Reader outer(sequence({crl,crl_size})); auto tbs=outer.next(); require(tbs.tag==0x30);
    auto signature_alg=outer.next(); require(signature_alg.tag==0x30);
    int algorithm=signature_algorithm(signature_alg.encoded); auto signature=outer.take(3); outer.end();
    require(signature.size>1 && signature.data[0]==0 && algorithm==parent.info.algorithm);
    Reader body(tbs.value); require(number(body.take(2))==1); // v2
    auto inner_alg=body.next(); require(equal(inner_alg.encoded,signature_alg.encoded));
    auto name=body.next(); require(name.tag==0x30 && equal(name.encoded,buffer(parent.info.subject)));
    auto updated=timestamp(body.next()); uint64_t next=0;
    if(!body.empty() && (body.peek()==0x17 || body.peek()==0x18)) { next=timestamp(body.next()); require(next>updated); }
    bool revoked=false; std::set<Bytes> serials;
    if(!body.empty() && body.peek()==0x30) {
        Reader entries(body.take(0x30)); require(!entries.empty());
        while(!entries.empty()) {
            require(serials.size()<100000); Reader entry(entries.take(0x30)); auto value=serial(entry.take(2));
            require(serials.insert(value.bytes()).second); require(timestamp(entry.next())<=updated);
            if(equal(value,child_meta.serial)) revoked=true;
            if(!entry.empty()) {
                Reader extensions(entry.take(0x30)); std::set<Bytes> seen; require(!extensions.empty());
                while(!extensions.empty()) {
                    auto e=extension(extensions,seen);
                    require(!ext_is(e.id,29)); // indirect CRLs unsupported, even if noncritical
                    if(ext_is(e.id,21)) { Reader reason(e.value); auto n=number(reason.take(0x0a)); reason.end(); require(n<=10 && n!=7 && n!=8 && !e.critical); }
                    else if(ext_is(e.id,24)) { Reader date(e.value); timestamp(date.next(),true); date.end(); require(!e.critical); }
                    else require(!e.critical);
                }
            }
            entry.end();
        }
    }
    if(!body.empty()) {
        Reader extensions(sequence(body.take(0xa0))); std::set<Bytes> seen; require(!extensions.empty());
        while(!extensions.empty()) {
            auto e=extension(extensions,seen); require(!ext_is(e.id,27) && !ext_is(e.id,28));
            if(ext_is(e.id,35)) {
                Reader aki(sequence(e.value));
                if(!aki.empty() && aki.peek()==0x80) {
                    auto id=aki.take(0x80); require(id.size>0);
                    if(!parent_meta.ski.empty()) require(equal(id,view(parent_meta.ski)));
                }
                aki.end(); require(!e.critical);
            } else if(ext_is(e.id,20)) { Reader n(e.value); serial(n.take(2),false); n.end(); require(!e.critical); }
            else require(!e.critical);
        }
    }
    body.end();
    success(digital_signature_verify(algorithm,tbs.encoded.data,tbs.encoded.size,nullptr,0,
        signature.data+1,signature.size-1,parent.info.public_key.data,parent.info.public_key.len));
    if(!next || at<updated || at>=next) return HCPABE_REVOCATION_UNKNOWN;
    return revoked ? HCPABE_REVOCATION_REVOKED : HCPABE_REVOCATION_GOOD;
}
}
extern "C" {
int signature_certificate_check_crl(const unsigned char *cert,size_t cert_len,const unsigned char *issuer,size_t issuer_len,
    const unsigned char *crl,size_t crl_len,uint64_t at,int *status) {
    if(!status) return HCPABE_ERR_INVALID_PARAM; *status=HCPABE_REVOCATION_UNKNOWN;
    return operation([&] { *status=check_crl(cert,cert_len,issuer,issuer_len,crl,crl_len,at); });
}
int signature_certificate_verify_chain_with_crls(const unsigned char *leaf,size_t leaf_len,
    const unsigned char *const *chain,const size_t *lengths,size_t count,const unsigned char *anchor,size_t anchor_len,
    const unsigned char *const *crls,const size_t *crl_lengths,size_t crl_count,uint64_t at,int *status) {
    if(!status) return HCPABE_ERR_INVALID_PARAM; *status=HCPABE_REVOCATION_UNKNOWN;
    return operation([&] {
        require(count<=16);
        success(signature_certificate_verify_chain(leaf,leaf_len,chain,lengths,count,anchor,anchor_len,at));
        const size_t edges=count==0 && equal({leaf,leaf_len},{anchor,anchor_len}) ? 0 : count+1;
        require(crl_count==edges && (!edges || (crls && crl_lengths)));
        int combined=HCPABE_REVOCATION_GOOD;
        for(size_t i=0;i<edges;++i) {
            int state=check_crl(i ? chain[i-1] : leaf,i ? lengths[i-1] : leaf_len,
                i<count ? chain[i] : anchor,i<count ? lengths[i] : anchor_len,crls[i],crl_lengths[i],at);
            if(state==HCPABE_REVOCATION_REVOKED) combined=state;
            else if(state==HCPABE_REVOCATION_UNKNOWN && combined!=HCPABE_REVOCATION_REVOKED) combined=state;
        }
        *status=combined;
    });
}
}
