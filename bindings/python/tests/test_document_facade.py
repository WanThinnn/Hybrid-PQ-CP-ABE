# SPDX-License-Identifier: Apache-2.0
"""Actual document workflows through scheme-configured objects."""
import base64
from pathlib import Path
import tempfile
import time
import unittest
from pq_cp_abe import PqCpAbe, Scheme, KemMode, SignatureKey, UserProfile, AbeError

PDF=(Path(__file__).resolve().parents[3]/'vendor/pqc-underskrift/tests/fixtures/sample.pdf').read_bytes()
CONFIG={'dimensions':[{'name':'role','attributes':['admin','denied']}]}


class DocumentFacade(unittest.TestCase):
    def test_native_and_wheel_prerelease_versions(self):
        from pq_cp_abe.selftest import _release_version
        self.assertEqual(_release_version('6.2.0-beta'),'6.2.0b0')
        self.assertEqual(_release_version('6.2.0-alpha.2'),'6.2.0a2')
        self.assertNotEqual(_release_version('6.2.0-beta.1'),'6.2.0b0')
        self.assertNotEqual(_release_version('6.2.0'),'6.2.0b0')

    def test_distinct_user_keys_are_not_server_keys(self):
        abe=PqCpAbe(scheme=Scheme.AC17);authority=abe.setup_with_signing()
        with abe.keygen_with_signing(authority.master_secret_key,'admin',algorithm=44) as first, \
             abe.keygen_with_signing(authority.master_secret_key,'denied',algorithm=44) as second:
            self.assertNotEqual(first.public_key,second.public_key)
            self.assertNotEqual(first.public_key,base64.b64decode(authority.verification_key))
            with abe.keygen_with_signing(authority.master_secret_key,'admin',algorithm=44) as same_attributes:
                self.assertNotEqual(first.public_key,same_attributes.public_key)
            message=b'user approval';signature=first.signer.sign(message)
            self.assertTrue(SignatureKey.verify(message,signature,first.public_key,44))
            self.assertFalse(SignatureKey.verify(message,signature,second.public_key,44))
            ciphertext=abe.encrypt(authority.public_key,message,'admin')
            self.assertEqual(abe.decrypt(first.secret_key,ciphertext),message)
            with self.assertRaises(AbeError):abe.decrypt(second.secret_key,ciphertext)
        with self.assertRaises(ValueError):first.signer.sign(b'closed')

    def test_client_local_user_keys_from_issued_abe_key(self):
        abe=PqCpAbe(scheme=Scheme.AC17);authority=abe.setup();issued=abe.keygen(authority.master_secret_key,'admin')
        from pq_cp_abe import UserSigningKeys
        with abe.create_user_keys(issued,algorithm=44) as first, UserSigningKeys.from_user_key(issued,algorithm=44) as second:
            self.assertEqual(first.secret_key,issued);self.assertEqual(second.secret_key,issued)
            self.assertNotEqual(first.public_key,second.public_key)
            message=b'client-local signer';signature=first.signer.sign(message)
            self.assertTrue(SignatureKey.verify(message,signature,first.public_key,44))
            self.assertFalse(SignatureKey.verify(message,signature,second.public_key,44))
            ciphertext=abe.encrypt(authority.public_key,message,'admin')
            self.assertEqual(abe.decrypt(first.secret_key,ciphertext),message)
        with self.assertRaises(ValueError):first.signer.sign(b'closed')

    def test_schemes_modes_signer_ownership_and_compatibility(self):
        backends=[PqCpAbe(scheme=Scheme.AC17),PqCpAbe(scheme=Scheme.TKN20)]
        backends += [PqCpAbe(config=CONFIG,mode=mode) for mode in KemMode]
        now=int(time.time())
        with SignatureKey.generate(1) as signer:
            cert=signer.issue_certificate('CN=User',not_before=now-60,not_after=now+3600)
            for abe in backends:
                with self.subTest(scheme=abe.scheme,mode=getattr(abe.backend,'mode',None)):
                    keys=abe.setup_with_signing(ml_dsa_parameter_set=87)
                    attributes='role::admin' if abe.scheme==Scheme.COVERCRYPT else 'admin'
                    secret=abe.keygen(keys.master_secret_key,attributes)
                    denied=abe.keygen(keys.master_secret_key,'role::denied' if abe.scheme==Scheme.COVERCRYPT else 'denied')
                    ct=abe.encrypt_and_sign_document(keys.public_key,PDF,attributes,signer=signer,certificate=cert,aes_key_bits=128)
                    self.assertEqual(ct[:3],bytes([3,int(abe.scheme),16]))
                    signed=abe.decrypt_and_verify_document(secret,ct,expected_certificate=cert)
                    self.assertEqual(SignatureKey.verify_document(signed,cert),1)
                    with self.assertRaises(AbeError):abe.decrypt_and_verify_document(denied,ct,expected_certificate=cert)
                    with self.assertRaises(TypeError):abe.encrypt_and_sign_document(keys.public_key,PDF,attributes,signer=object(),certificate=cert)
                    with SignatureKey.from_ml_dsa(base64.b64decode(keys.verification_key),base64.b64decode(keys.signing_key)) as agency:
                        agency_cert=agency.issue_certificate('CN=Agency',not_before=now-60,not_after=now+3600)
                        updated=abe.countersign_document(keys.public_key,secret,ct,attributes,signer=agency,
                            user_certificate=cert,server_certificate=agency_cert)
                        result=abe.decrypt_and_verify_document(secret,updated,expected_certificate=agency_cert,index=1)
                        SignatureKey.verify_document(result,cert,require_current_revision=False)
                        old=abe.encrypt_and_sign(keys.public_key,keys.signing_key,PDF,attributes,aes_key_bits=256)
                        upgraded=abe.update_legacy_ciphertext(old,secret,keys.verification_key,signer=signer,certificate=cert)
                        SignatureKey.verify_document(upgraded,cert)
            # Facade never closes the caller's key.
            self.assertTrue(SignatureKey.verify(b'x',signer.sign(b'x'),signer.public_key,signer.algorithm))
        with self.assertRaises(ValueError):backends[0].encrypt_and_sign_document(keys.public_key,PDF,'admin',signer=signer,certificate=cert)

    def test_file_contract_and_profile_import_path(self):
        abe=PqCpAbe(scheme=Scheme.AC17);keys=abe.setup();secret=abe.keygen(keys.master_secret_key,'admin')
        with tempfile.TemporaryDirectory() as temp,SignatureKey.generate(44) as signer:
            p=Path(temp);now=int(time.time());cert=signer.issue_certificate('CN=File',not_before=now-60,not_after=now+3600)
            (p/'pk').write_bytes(base64.b64encode(keys.public_key));(p/'sk').write_bytes(base64.b64encode(secret))
            (p/'cert').write_bytes(cert);(p/'pdf').write_bytes(PDF)
            abe.encrypt_and_sign_document_file(p/'pk',p/'pdf','admin',p/'ct',signer=signer,certificate_file=p/'cert')
            abe.decrypt_and_verify_document_file(p/'sk',p/'ct',p/'out',certificate_file=p/'cert')
            SignatureKey.verify_document((p/'out').read_bytes(),cert)
            with self.assertRaises(AbeError):abe.decrypt_and_verify_document_file(p/'sk',p/'ct',p/'out',certificate_file=p/'cert')
            with UserProfile.create(p/'profile',secret) as profile:self.assertTrue(profile.public_key)
            from pq_cp_abe.signatures import SignatureKey as OldSignatureImport
            from pq_cp_abe.user_profile import UserProfile as OldProfileImport
            self.assertIs(OldSignatureImport,SignatureKey);self.assertIs(OldProfileImport,UserProfile)


if __name__=='__main__':unittest.main(verbosity=2)
