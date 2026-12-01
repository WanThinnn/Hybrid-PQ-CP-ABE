# SPDX-License-Identifier: Apache-2.0
"""Deterministic malformed PDF/CMS acceptance using real native signatures."""
import ctypes as c
import re
import tempfile
from pathlib import Path
import unittest
import test_pdf_signature_native as native
P, N = native.P, native.N


def der_nodes(data, start=0, stop=None):
    """Offsets in a valid test CMS, not a production DER parser."""
    stop = len(data) if stop is None else stop
    while start < stop:
        tag, pos = data[start], start+1
        size = data[pos]; pos += 1
        if size & 128:
            count = size & 127
            size = int.from_bytes(data[pos:pos+count], 'big'); pos += count
        end = pos+size
        if end > stop: raise ValueError("invalid test DER")
        yield tag, start, pos, end
        if tag & 32:
            yield from der_nodes(data,pos,end)
        start = end


class NegativePdf(native.PdfSignatures):
    def test_malformed_pdf_cms_matrix(self):
        for algorithm in (0,1,2,3,44,65,87):
            with self.subTest(algorithm=algorithm), tempfile.TemporaryDirectory() as temp:
                path=Path(temp)/'user'
                self.assertEqual(self.lib.user_profile_create(str(path).encode(),b'abe',3,algorithm),0)
                user=self.load(path); cert=self.certificate(user)
                signed=self.sign_pdf(user,cert,self.pdf)
                match=re.search(rb'/Contents\s*<([0-9A-Fa-f]+)>',signed)
                self.assertIsNotNone(match)
                raw=bytes.fromhex(match[1].decode()); nodes=list(der_nodes(raw,0,next(der_nodes(raw))[3]))
                cms_size=nodes[0][3]
                def cms_change(offset, value=None):
                    changed=bytearray(raw); changed[offset]=changed[offset]^1 if value is None else value
                    return signed[:match.start(1)]+changed.hex().upper().encode()+signed[match.end(1):]
                cases={'DER tag':cms_change(0,0x31),'DER length':cms_change(2),
                       'nonzero padding':cms_change(cms_size,1),'truncated PDF':signed[:-32]}
                # SignedAttrs OIDs: messageDigest and contentType.
                for name,oid in [('digest',bytes.fromhex('06092a864886f70d010904')),
                                 ('contentType',bytes.fromhex('06092a864886f70d010903'))]:
                    offset=raw.index(oid)
                    cases[name+' OID']=cms_change(offset+len(oid)-1)
                    cases[name+' duplicate attribute']=cms_change(offset+len(oid)-1,3 if name=='digest' else 4)
                # Last large OCTET STRING is SignerInfo.signature. Mutate both
                # ends so hybrid PQ and traditional components are checked.
                signature=[n for n in nodes if n[0]==4 and n[3]-n[2]>2000][-1]
                cases['PQ signature']=cms_change(signature[2]+20)
                cases['traditional/signature tail']=cms_change(signature[3]-1)
                attrs=[n for n in nodes if n[0]==0xa0 and 60 < n[3]-n[2] < 1000][-1]
                cases['SignedAttrs tag']=cms_change(attrs[1],0xa1)
                cases['SignedAttrs indefinite DER length']=cms_change(attrs[1]+1,0x80)
                digest=[n for n in nodes if n[0]==4 and n[3]-n[2] in (32,64)][-1]
                cases['SignedAttrs messageDigest value']=cms_change(digest[2])
                br=re.search(rb'/ByteRange\s*\[([^]]+)\]',signed)
                values=list(map(int,br[1].split()))
                for name,nums in [('nonzero start',[1,*values[1:]]),('overlap',[0,values[2]+1,*values[2:]]),
                                  ('out of bounds',[*values[:3],len(signed)+1]),
                                  ('wrong gap',[0,values[1]-1,*values[2:]])]:
                    text=' '.join(map(str,nums)).encode()
                    self.assertLessEqual(len(text),len(br[1]))
                    cases['ByteRange '+name]=signed[:br.start(1)]+text.ljust(len(br[1]))+signed[br.end(1):]
                for name,changed in cases.items():
                    with self.subTest(case=name):
                        self.assertNotEqual(self.verify_pdf(changed,cert)[0],0)
                # A valid but unrelated certificate must not establish trust.
                other=Path(temp)/'other'
                self.assertEqual(self.lib.user_profile_create(str(other).encode(),b'abe',3,algorithm),0)
                other_user=self.load(other); other_cert=self.certificate(other_user)
                self.assertNotEqual(self.verify_pdf(signed,other_cert)[0],0)
                out,length=P(),N()
                status=self.lib.user_profile_sign_pdf(other_user,cert,len(cert),None,None,0,
                                                     self.pdf,len(self.pdf),c.byref(out),c.byref(length))
                self.assertNotEqual(status,0); self.assertFalse(out.value); self.assertEqual(length.value,0)


if __name__=='__main__':
    unittest.main(verbosity=2)
