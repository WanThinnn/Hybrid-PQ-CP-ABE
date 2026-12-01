"""Actual native user-profile persistence/signing and ABE integration checks."""
# SPDX-License-Identifier: Apache-2.0
import ctypes as c
import base64
import os
from pathlib import Path
import tempfile
import unittest
import test_composite_signature as native

P, N, B, OUT = native.P, native.N, native.B, native.OUT


class UserProfiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        native.CompositeSignatures.setUpClass()
        cls.lib = native.CompositeSignatures.lib
        cls.lib.user_profile_create.argtypes = [B, B, N, c.c_int]
        cls.lib.user_profile_load.argtypes = [B, c.POINTER(P)]
        cls.lib.user_profile_free.argtypes = [P]
        cls.lib.user_profile_free.restype = None
        cls.lib.user_profile_public_key.argtypes = [P, c.POINTER(c.c_int), *OUT]
        cls.lib.user_profile_sign.argtypes = [P, B, N, B, N, *OUT]
        cls.lib.user_profile_decrypt.argtypes = [P, B, N, *OUT]
        cls.lib.user_profile_decrypt_and_verify.argtypes = [P, B, N, B, N, *OUT]
        cls.lib.hybrid_cpabe_setupBuffer_with_ml_dsa.argtypes = [*OUT, *OUT, *OUT, *OUT, c.c_int, c.c_int]
        cls.lib.hybrid_cpabe_genkeyBuffer_with_scheme.argtypes = [B, N, B, *OUT, c.c_int]
        cls.lib.hybrid_cpabe_encryptBuffer_with_params.argtypes = [B, N, B, N, B, *OUT, c.c_int, c.c_int]
        cls.lib.hybrid_cpabe_encryptBuffer_and_sign_with_params.argtypes = [B, N, B, N, B, N, B, *OUT, c.c_int, c.c_int, c.c_int]

    def output(self, fn, *args):
        data, size = P(), N()
        self.assertEqual(fn(*args, c.byref(data), c.byref(size)), 0)
        try:
            return c.string_at(data, size.value)
        finally:
            self.lib.freeBuffer(data)

    def load(self, path):
        handle = P()
        self.assertEqual(self.lib.user_profile_load(str(path).encode(), c.byref(handle)), 0)
        self.addCleanup(self.lib.user_profile_free, handle)
        return handle

    def public(self, handle):
        algorithm = c.c_int()
        public = self.output(self.lib.user_profile_public_key, handle, c.byref(algorithm))
        return algorithm.value, public

    def test_all_seven_keys_persist_and_sign(self):
        with tempfile.TemporaryDirectory() as temp:
            for algorithm in [0, 1, 2, 3, 44, 65, 87]:
                with self.subTest(algorithm=algorithm):
                    path = Path(temp) / f'user-{algorithm}-profile-\u2603'
                    abe = b'ABE bytes are preserved, not re-encoded\0\xff'
                    self.assertEqual(self.lib.user_profile_create(str(path).encode(), abe, len(abe), algorithm), 0)
                    self.assertEqual(base64.b64decode((path / 'user.key').read_bytes(), validate=True), abe)
                    if os.name != 'nt':
                        self.assertEqual(path.stat().st_mode & 0o777, 0o700)
                        self.assertEqual((path / 'signing.key').stat().st_mode & 0o777, 0o600)
                    first, second = self.load(path), self.load(path)
                    self.assertEqual(self.public(first), self.public(second))
                    alg, pk = self.public(second)
                    self.assertEqual(alg, algorithm)
                    message, context = b'user document\0', b'profile test'
                    sig = self.output(self.lib.user_profile_sign, second, message, len(message), context, len(context))
                    self.assertEqual(self.lib.digital_signature_verify(algorithm, message, len(message), context,
                                     len(context), sig, len(sig), pk, len(pk)), 0)
                    self.assertNotEqual(self.lib.digital_signature_verify(algorithm, b'other', 5, context,
                                        len(context), sig, len(sig), pk, len(pk)), 0)
                    self.assertNotEqual(self.lib.user_profile_create(str(path).encode(), abe, len(abe), algorithm), 0)
                    self.assertEqual(self.public(self.load(path)), (algorithm, pk))

    def test_invalid_and_incomplete_profiles(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'profile'
            self.assertNotEqual(self.lib.user_profile_create(str(path).encode(), b'x', 1, 999), 0)
            self.assertFalse(path.exists())
            self.assertEqual(self.lib.user_profile_create(str(path).encode(), b'x', 1, 44), 0)
            originals = {p.name: p.read_bytes() for p in path.iterdir()}
            mutations = [('profile.meta', b'invalid'), ('profile.meta', originals['profile.meta'][:-1] + b'\x57'),
                         ('signing.key', b'invalid'), ('signing.key', originals['signing.key'] + b'\0'),
                         ('signing.key', originals['signing.key'][:9] + bytes([originals['signing.key'][9] ^ 1]) + originals['signing.key'][10:]),
                         ('signing-public.key', b'invalid'), ('user.key', b'')]
            for filename, value in mutations:
                with self.subTest(filename=filename, size=len(value)):
                    target = path / filename
                    target.write_bytes(value)
                    handle = P(123)
                    self.assertNotEqual(self.lib.user_profile_load(str(path).encode(), c.byref(handle)), 0)
                    self.assertFalse(handle.value)
                    target.write_bytes(originals[filename])
            (path / 'profile.meta').unlink()
            handle = P()
            self.assertNotEqual(self.lib.user_profile_load(str(path).encode(), c.byref(handle)), 0)
        for fn, args in [(self.lib.user_profile_sign, (None, b'x', 1, None, 0)),
                         (self.lib.user_profile_decrypt, (None, b'x', 1))]:
            out, size = P(123), N(123)
            self.assertEqual(fn(*args, c.byref(out), c.byref(size)), -5)
            self.assertFalse(out.value)
            self.assertEqual(size.value, 0)
        self.lib.user_profile_free(None)

    def test_abe_decrypt_and_separate_server_signature(self):
        outputs = [(P(), N()) for _ in range(4)]
        arguments = [x for p, n in outputs for x in (c.byref(p), c.byref(n))]
        self.assertEqual(self.lib.hybrid_cpabe_setupBuffer_with_ml_dsa(*arguments, 0, 44), 0)
        try:
            pk, msk, server_pk, server_sk = [c.string_at(p, n.value) for p, n in outputs]
        finally:
            for p, _ in outputs:
                self.lib.freeBuffer(p)
        raw, length = P(), N()
        self.assertEqual(self.lib.hybrid_cpabe_genkeyBuffer_with_scheme(msk, len(msk), b'admin it',
                         c.byref(raw), c.byref(length), 0), 0)
        try:
            abe = c.string_at(raw, length.value)
        finally:
            self.lib.freeBuffer(raw)
        message = b'actual ABE envelope\0\xff'
        ct, size = P(), N()
        self.assertEqual(self.lib.hybrid_cpabe_encryptBuffer_and_sign_with_params(pk, len(pk), server_sk,
                         len(server_sk), message, len(message), b'admin', c.byref(ct), c.byref(size), 0, 256, 44), 0)
        try:
            ciphertext = c.string_at(ct, size.value)
        finally:
            self.lib.freeBuffer(ct)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'profile'
            # User selects hybrid; server keeps its independent ML-DSA-44 pair.
            self.assertEqual(self.lib.user_profile_create(str(path).encode(), abe, len(abe), 1), 0)
            profile = self.load(path)
            plain_ct, plain_size = P(), N()
            self.assertEqual(self.lib.hybrid_cpabe_encryptBuffer_with_params(pk, len(pk), message, len(message),
                             b'admin', c.byref(plain_ct), c.byref(plain_size), 0, 256), 0)
            try:
                plain_ciphertext = c.string_at(plain_ct, plain_size.value)
            finally:
                self.lib.freeBuffer(plain_ct)
            self.assertEqual(self.output(self.lib.user_profile_decrypt, profile,
                             plain_ciphertext, len(plain_ciphertext)), message)
            recovered = self.output(self.lib.user_profile_decrypt_and_verify, profile, server_pk, len(server_pk),
                                    ciphertext, len(ciphertext))
            self.assertEqual(recovered, message)
            _, user_pk = self.public(profile)
            out, length = P(), N()
            self.assertNotEqual(self.lib.user_profile_decrypt_and_verify(profile, user_pk, len(user_pk), ciphertext,
                                len(ciphertext), c.byref(out), c.byref(length)), 0)
            self.assertFalse(out.value)
            self.assertEqual(length.value, 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
