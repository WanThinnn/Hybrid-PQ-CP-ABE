# SPDX-License-Identifier: Apache-2.0
import base64
from pathlib import Path
import tempfile
import time
import unittest
from pq_cp_abe import (SignatureKey, SignatureAlgorithm, UserProfile, verify_signature, verify_csr,
                       verify_pdf, pdf_certificate, verify_certificate_chain, verify_ciphertext, decrypt_pdf,
                       setup_with_signing, generate_secret_key, encrypt_and_sign, Scheme, AbeError)
from pq_cp_abe import DocumentFormat, decrypt_and_verify_document_file, verify_document


class PdfBindings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pdf = (Path(__file__).resolve().parents[3] / 'vendor/pqc-underskrift/tests/fixtures/sample.pdf').read_bytes()
        cls.now = int(time.time())

    def cert(self, key, ca=False):
        return key.issue_certificate('CN=SDK Test', not_before=self.now-60, not_after=self.now+86400, is_ca=ca)

    def test_all_algorithms_key_csr_and_pdf(self):
        for algorithm in SignatureAlgorithm:
            with self.subTest(algorithm=algorithm), SignatureKey.generate(algorithm) as key:
                verify_csr(key.csr('CN=CSR Test'), key.public_key, algorithm)
                with SignatureKey.from_encoded(key.export()) as reloaded:
                    self.assertEqual(reloaded.public_key, key.public_key)
                    self.assertTrue(verify_signature(b'message', reloaded.sign(b'message'), key.public_key, algorithm))
                cert = self.cert(key)
                signed = key.sign_pdf(self.pdf, cert)
                self.assertEqual(verify_pdf(signed, cert), algorithm)
                self.assertEqual(pdf_certificate(signed), cert)
                with self.assertRaises(AbeError):
                    verify_pdf(signed, cert, at=self.now+86401)
                with self.assertRaises(AbeError):
                    key.update_detached(self.pdf, key.sign(b'different'), key.public_key, algorithm, cert)
                upgraded = key.update_detached(self.pdf, key.sign(self.pdf), key.public_key, algorithm, cert)
                self.assertEqual(verify_pdf(upgraded, cert), algorithm)

    def test_profile_two_trust_modes_and_legacy_migration(self):
        authority = setup_with_signing(scheme=Scheme.AC17, ml_dsa_parameter_set=44)
        user_abe = generate_secret_key(authority.master_secret_key, 'admin', scheme=Scheme.AC17)
        with tempfile.TemporaryDirectory() as temp, SignatureKey.from_ml_dsa(
                base64.b64decode(authority.verification_key), base64.b64decode(authority.signing_key), 44) as server:
            with UserProfile.create(Path(temp)/'user', user_abe, SignatureAlgorithm.ML_DSA_65_ED25519) as user:
                verify_csr(user.csr('CN=User'), user.public_key, user.algorithm)
                cert = user.certificate('CN=User', not_before=self.now-60, not_after=self.now+86400)
                ciphertext = user.encrypt_and_sign_document(self.pdf, cert, authority.public_key, 'admin')
                signed = user.decrypt_pdf(ciphertext, cert)
                self.assertEqual(verify_pdf(signed, cert), user.algorithm)
                envelope = server.sign_ciphertext(ciphertext, metadata=b'request-1')
                self.assertEqual(verify_ciphertext(envelope, server.public_key, 44, expected_metadata=b'request-1'), ciphertext)
                with self.assertRaises(AbeError):
                    verify_ciphertext(envelope, server.public_key, 44, expected_metadata=b'request-2')
                agency_cert = self.cert(server)
                updated = server.countersign_document(ciphertext, cert, agency_cert, user_abe, authority.public_key, 'admin')
                final = decrypt_pdf(user_abe, updated, agency_cert, index=1)
                self.assertEqual(verify_pdf(final, cert, require_current_revision=False), user.algorithm)
                self.assertEqual(verify_pdf(final, agency_cert, index=1), 44)
                old = encrypt_and_sign(authority.public_key, authority.signing_key, self.pdf, 'admin',
                                       scheme=Scheme.AC17, ml_dsa_parameter_set=44)
                migrated = server.update_legacy_ciphertext(old, user_abe, authority.verification_key, agency_cert)
                self.assertEqual(verify_pdf(migrated, agency_cert), 44)

    def test_explicit_certificate_chain(self):
        with SignatureKey.generate(1) as root, SignatureKey.generate(87) as user:
            ca = self.cert(root, True)
            leaf = root.issue_certificate('CN=User', subject_public_key=user.public_key, subject_algorithm=user.algorithm,
                                         issuer_certificate=ca, not_before=self.now, not_after=self.now+3600)
            verify_certificate_chain(leaf, ca)
            signed = user.sign_pdf(self.pdf, leaf, chain=(ca,))
            self.assertEqual(verify_pdf(signed, leaf), 87)
            with self.assertRaises(AbeError):
                verify_certificate_chain(leaf, self.cert(user))

    def test_file_api_and_explicit_format(self):
        authority=setup_with_signing(scheme=Scheme.AC17,ml_dsa_parameter_set=44)
        user=generate_secret_key(authority.master_secret_key,'admin',scheme=Scheme.AC17)
        with tempfile.TemporaryDirectory() as temp, SignatureKey.generate(1) as key:
            path=Path(temp)
            pk_file,sk_file,cert_file,document_file,ct_file,out_file=[path/name for name in
                ['public.key','user.key','certificate.der','document.data','ciphertext.data','recovered.data']]
            pk_file.write_bytes(base64.b64encode(authority.public_key))
            sk_file.write_bytes(base64.b64encode(user))
            cert=self.cert(key);cert_file.write_bytes(cert);document_file.write_bytes(self.pdf)
            key.encrypt_and_sign_file(pk_file,cert_file,document_file,'admin',ct_file,format=DocumentFormat.PDF)
            decrypt_and_verify_document_file(sk_file,cert_file,ct_file,out_file,format=DocumentFormat.PDF)
            self.assertEqual(verify_document(out_file.read_bytes(),cert,format=DocumentFormat.PDF),key.algorithm)
            original=out_file.read_bytes()
            with self.assertRaises(AbeError):
                decrypt_and_verify_document_file(sk_file,cert_file,ct_file,out_file)
            self.assertEqual(out_file.read_bytes(),original)
            # Fail closed on output creation/read failures; preserve existing
            # directories/files and never leave plaintext after failed verify.
            for target in (path/'missing'/'out.pdf', path):
                with self.assertRaises(AbeError):
                    decrypt_and_verify_document_file(sk_file,cert_file,ct_file,target)
            failed_output=path/'must-not-exist.pdf'
            damaged=bytearray(ct_file.read_bytes());damaged[-1]^=1;ct_file.write_bytes(damaged)
            with self.assertRaises(AbeError):
                decrypt_and_verify_document_file(sk_file,cert_file,ct_file,failed_output)
            self.assertFalse(failed_output.exists())
            with self.assertRaises(AbeError):
                key.encrypt_and_sign_file(pk_file,cert_file,document_file,'admin',path/'missing'/'ct')
            self.assertEqual(document_file.read_bytes(),self.pdf)
            with self.assertRaises(ValueError):key.sign_document(self.pdf,cert,format=999)


if __name__ == '__main__':
    unittest.main()
