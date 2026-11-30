# SPDX-License-Identifier: Apache-2.0
"""Real seven-algorithm PDF/CMS signatures, explicit trust and multiple revisions."""
import ctypes as c
import base64
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import test_user_profile as profiles

P, N, B, OUT = profiles.P, profiles.N, profiles.B, profiles.OUT
U = c.c_uint64


class PdfSignatures(profiles.UserProfiles):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.lib.user_profile_certificate.argtypes = [P, B, U, U, c.c_int, *OUT]
        cls.lib.user_profile_sign_pdf.argtypes = [P, B, N, P, P, N, B, N, *OUT]
        cls.lib.pdf_signature_verify.argtypes = [B, N, N, B, N, U, c.c_int, c.POINTER(c.c_int)]
        cls.lib.pdf_signature_certificate.argtypes = [B, N, N, *OUT]
        cls.lib.signature_certificate_issue.argtypes = [P, c.c_int, B, N, B, U, U, c.c_int, B, N, *OUT]
        cls.lib.signature_certificate_verify_chain.argtypes = [B, N, P, P, N, B, N, U]
        cls.lib.digital_signature_import_ml_dsa.argtypes = [c.c_int, B, N, B, N, c.POINTER(P)]
        cls.lib.hybrid_cpabe_signBuffer_ciphertext.argtypes = [P, B, N, B, N, *OUT]
        cls.lib.hybrid_cpabe_verifyBuffer_ciphertext.argtypes = [c.c_int, B, N, B, N, B, N, *OUT]
        cls.lib.user_profile_encryptBuffer_and_sign_document_with_params.argtypes = [c.c_int, P, B, N, P, P, N, B, N, c.c_int, c.c_int, B, N, B, *OUT]
        cls.lib.user_profile_decryptBuffer_and_verify_document.argtypes = [c.c_int, P, B, N, B, N, N, U, c.c_int, *OUT]
        cls.lib.hybrid_cpabe_decryptBuffer_and_verify_document.argtypes = [c.c_int, B, N, B, N, B, N, N, U, c.c_int, *OUT]
        cls.lib.hybrid_cpabe_countersignBuffer_document_with_params.argtypes = [c.c_int, P, B, N, P, P, N, B, N, B, N, B, N, U, B, N, c.c_int, c.c_int, B, *OUT]
        cls.lib.hybrid_cpabe_updateBuffer_signature_document_from_ciphertext.argtypes = [c.c_int, P, B, N, B, N, B, N, B, N, *OUT]
        cls.lib.hybrid_cpabe_updateBuffer_signature_document_from_detached.argtypes = [c.c_int, P, B, N, B, N, c.c_int, B, N, B, N, B, N, *OUT]
        cls.pdf = (profiles.native.ROOT / 'vendor/pqc-underskrift/tests/fixtures/sample.pdf').read_bytes()
        cls.now = int(time.time())

    def authority(self, scheme=0):
        outputs = [(P(), N()) for _ in range(4)]
        arguments = [v for p, n in outputs for v in (c.byref(p), c.byref(n))]
        self.assertEqual(self.lib.hybrid_cpabe_setupBuffer_with_ml_dsa(*arguments, scheme, 44), 0)
        try:
            pk, msk, server_pk, server_sk = [c.string_at(p, n.value) for p, n in outputs]
        finally:
            for p, _ in outputs:
                self.lib.freeBuffer(p)
        key, key_len = P(), N()
        self.assertEqual(self.lib.hybrid_cpabe_genkeyBuffer_with_scheme(msk, len(msk), b'admin it', c.byref(key), c.byref(key_len), scheme), 0)
        try:
            abe = c.string_at(key, key_len.value)
        finally:
            self.lib.freeBuffer(key)
        raw_pk, raw_sk = base64.b64decode(server_pk), base64.b64decode(server_sk)
        server = P()
        self.assertEqual(self.lib.digital_signature_import_ml_dsa(44, raw_pk, len(raw_pk), raw_sk, len(raw_sk), c.byref(server)), 0)
        self.addCleanup(self.lib.composite_signature_key_free, server)
        cert = self.output(self.lib.signature_certificate_issue, server, 44, raw_pk, len(raw_pk), b'CN=Agency',
                           self.now - 60, self.now + 86400, 0, None, 0)
        return pk, abe, server_pk, server_sk, raw_pk, server, cert

    def certificate(self, profile, ca=0):
        return self.output(self.lib.user_profile_certificate, profile, b'CN=User,O=SDK Tests',
                           self.now - 60, self.now + 86400, ca)

    def sign_pdf(self, profile, certificate, pdf):
        return self.output(self.lib.user_profile_sign_pdf, profile, certificate, len(certificate),
                           None, None, 0, pdf, len(pdf))

    def verify_pdf(self, pdf, cert, index=0, current=1, at=None):
        algorithm = c.c_int(999)
        status = self.lib.pdf_signature_verify(pdf, len(pdf), index, cert, len(cert),
                                              self.now if at is None else at, current, c.byref(algorithm))
        return status, algorithm.value

    def test_real_pdf_for_all_seven_algorithms(self):
        with tempfile.TemporaryDirectory() as temp:
            for algorithm in [0, 1, 2, 3, 44, 65, 87]:
                with self.subTest(algorithm=algorithm):
                    path = Path(temp) / str(algorithm)
                    self.assertEqual(self.lib.user_profile_create(str(path).encode(), b'abe', 3, algorithm), 0)
                    user = self.load(path)
                    cert = self.certificate(user)
                    signed = self.sign_pdf(user, cert, self.pdf)
                    self.assertTrue(signed.startswith(self.pdf))
                    self.assertEqual(self.verify_pdf(signed, cert), (0, algorithm))
                    self.assertEqual(self.output(self.lib.pdf_signature_certificate, signed, len(signed), 0), cert)
                    tampered = bytearray(signed)
                    position = tampered.find(b'MediaBox')
                    self.assertGreater(position, 0)
                    tampered[position] ^= 1
                    self.assertNotEqual(self.verify_pdf(bytes(tampered), cert)[0], 0)
                    self.assertNotEqual(self.verify_pdf(signed, cert, at=self.now + 86401)[0], 0)
                    self.assertNotEqual(self.verify_pdf(signed, cert + b'\0')[0], 0)

    def test_second_signature_preserves_first(self):
        with tempfile.TemporaryDirectory() as temp:
            users, certs = [], []
            for algorithm in [1, 65]:
                path = Path(temp) / str(algorithm)
                self.assertEqual(self.lib.user_profile_create(str(path).encode(), b'abe', 3, algorithm), 0)
                users.append(self.load(path))
                certs.append(self.certificate(users[-1]))
            first = self.sign_pdf(users[0], certs[0], self.pdf)
            second = self.sign_pdf(users[1], certs[1], first)
            self.assertTrue(second.startswith(first))
            self.assertEqual(self.verify_pdf(second, certs[0], current=0), (0, 1))
            self.assertNotEqual(self.verify_pdf(second, certs[0], current=1)[0], 0)
            self.assertEqual(self.verify_pdf(second, certs[1], index=1), (0, 65))
            self.assertNotEqual(self.verify_pdf(second, certs[1], index=0)[0], 0)

    def test_ca_issued_leaf_and_explicit_anchor(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'leaf'
            self.assertEqual(self.lib.user_profile_create(str(path).encode(), b'abe', 3, 44), 0)
            leaf = self.load(path)
            leaf_alg, leaf_pk = self.public(leaf)
            pk, pk_len, ca_key = P(), N(), P()
            self.assertEqual(self.lib.digital_signature_generate_keypair(1, c.byref(pk), c.byref(pk_len), c.byref(ca_key)), 0)
            self.addCleanup(self.lib.composite_signature_key_free, ca_key)
            try:
                ca_pk = c.string_at(pk, pk_len.value)
            finally:
                self.lib.freeBuffer(pk)
            root = self.output(self.lib.signature_certificate_issue, ca_key, 1, ca_pk, len(ca_pk), b'CN=SDK Test CA',
                               self.now - 60, self.now + 86400, 1, None, 0)
            cert = self.output(self.lib.signature_certificate_issue, ca_key, leaf_alg, leaf_pk, len(leaf_pk),
                               b'CN=SDK Leaf', self.now, self.now + 3600, 0, root, len(root))
            self.assertEqual(self.lib.signature_certificate_verify_chain(cert, len(cert), None, None, 0,
                                                                        root, len(root), self.now), 0)
            unrelated = self.certificate(leaf)
            self.assertNotEqual(self.lib.signature_certificate_verify_chain(cert, len(cert), None, None, 0,
                                                                           unrelated, len(unrelated), self.now), 0)
            signed = self.sign_pdf(leaf, cert, self.pdf)
            self.assertEqual(self.verify_pdf(signed, cert), (0, 44))

    def test_pdf_abe_and_two_server_trust_modes(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ):
            config = Path(temp) / 'covercrypt.json'
            config.write_text('{"dimensions":[{"name":"admin","attributes":["present","absent"]},{"name":"it","attributes":["present","absent"]}]}')
            os.environ['HCPABE_COVERCRYPT_CONFIG'] = str(config)
            os.environ['HCPABE_COVERCRYPT_MODE'] = 'hybridized'
            for scheme in [0, 1, 2]:
                with self.subTest(scheme=scheme):
                    pk, abe, _, _, server_pk, server, server_cert = self.authority(scheme)
                    path = Path(temp) / str(scheme)
                    self.assertEqual(self.lib.user_profile_create(str(path).encode(), abe, len(abe), 1), 0)
                    user = self.load(path)
                    cert = self.certificate(user)
                    encrypted = self.output(self.lib.user_profile_encryptBuffer_and_sign_document_with_params, 1, user, cert, len(cert),
                        None, None, 0, pk, len(pk), scheme, 256, self.pdf, len(self.pdf), b'admin')
                    recovered = self.output(self.lib.user_profile_decryptBuffer_and_verify_document, 1, user, encrypted, len(encrypted),
                        cert, len(cert), 0, self.now, 1)
                    self.assertEqual(self.verify_pdf(recovered, cert), (0, 1))
                    metadata = b'{"request_id":"test-1","tenant":"agency"}'
                    envelope = self.output(self.lib.hybrid_cpabe_signBuffer_ciphertext, server, encrypted, len(encrypted), metadata, len(metadata))
                    self.assertEqual(self.output(self.lib.hybrid_cpabe_verifyBuffer_ciphertext, 44, server_pk, len(server_pk),
                        envelope, len(envelope), metadata, len(metadata)), encrypted)
                    out, size = P(), N()
                    self.assertNotEqual(self.lib.hybrid_cpabe_verifyBuffer_ciphertext(44, server_pk, len(server_pk), envelope,
                        len(envelope), b'other request', 13, c.byref(out), c.byref(size)), 0)
                    self.assertFalse(out.value)
                    updated = self.output(self.lib.hybrid_cpabe_countersignBuffer_document_with_params, 1, server, server_cert, len(server_cert),
                        None, None, 0, abe, len(abe), encrypted, len(encrypted), cert, len(cert), self.now,
                        pk, len(pk), scheme, 256, b'admin')
                    final = self.output(self.lib.hybrid_cpabe_decryptBuffer_and_verify_document, 1, abe, len(abe), updated, len(updated),
                        server_cert, len(server_cert), 1, self.now, 1)
                    self.assertEqual(self.verify_pdf(final, cert, current=0), (0, 1))
                    self.assertEqual(self.verify_pdf(final, server_cert, index=1), (0, 44))

    def test_migrate_legacy_payload_and_detached_signature(self):
        _, abe, server_pk, server_sk, raw_pk, key, cert = self.authority()
        # Create an old V3 signed ABE payload with no embedded PDF signature.
        # authority() supplied an ABE key: use a fresh matching setup for migration.
        outputs = [(P(), N()) for _ in range(4)]
        args = [v for p, n in outputs for v in (c.byref(p), c.byref(n))]
        self.assertEqual(self.lib.hybrid_cpabe_setupBuffer_with_ml_dsa(*args, 0, 44), 0)
        try:
            pk, msk, verify, signing = [c.string_at(p, n.value) for p, n in outputs]
        finally:
            for p, _ in outputs: self.lib.freeBuffer(p)
        user_ptr, user_len = P(), N()
        self.assertEqual(self.lib.hybrid_cpabe_genkeyBuffer_with_scheme(msk, len(msk), b'admin', c.byref(user_ptr), c.byref(user_len), 0), 0)
        try: user = c.string_at(user_ptr, user_len.value)
        finally: self.lib.freeBuffer(user_ptr)
        out, length = P(), N()
        self.assertEqual(self.lib.hybrid_cpabe_encryptBuffer_and_sign_with_params(pk, len(pk), signing, len(signing),
            self.pdf, len(self.pdf), b'admin', c.byref(out), c.byref(length), 0, 256, 44), 0)
        try: old = c.string_at(out, length.value)
        finally: self.lib.freeBuffer(out)
        upgraded = self.output(self.lib.hybrid_cpabe_updateBuffer_signature_document_from_ciphertext, 1, key, cert, len(cert), user, len(user),
            verify, len(verify), old, len(old))
        self.assertEqual(self.verify_pdf(upgraded, cert), (0, 44))
        detached = self.output(self.lib.digital_signature_sign, key, self.pdf, len(self.pdf), None, 0)
        upgraded = self.output(self.lib.hybrid_cpabe_updateBuffer_signature_document_from_detached, 1, key, cert, len(cert), self.pdf, len(self.pdf), 44,
            raw_pk, len(raw_pk), detached, len(detached), None, 0)
        self.assertEqual(self.verify_pdf(upgraded, cert), (0, 44))
        tampered = detached[:-1] + bytes([detached[-1] ^ 1])
        out, length = P(), N()
        self.assertNotEqual(self.lib.hybrid_cpabe_updateBuffer_signature_document_from_detached(1, key, cert, len(cert), self.pdf, len(self.pdf), 44,
            raw_pk, len(raw_pk), tampered, len(tampered), None, 0, c.byref(out), c.byref(length)), 0)
        self.assertFalse(out.value)


if __name__ == '__main__':
    unittest.main(verbosity=2)
