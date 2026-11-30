"""Native Composite signing: published RFC 10073 vectors and failure cases.

Usage: python tests/test_composite_signature.py [path/to/native/library]
Only the Python standard library is required. No tests generate fake signatures.
"""
import base64
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / 'lib' / ('libhybrid-pq-cp-abe.dll' if os.name == 'nt' else
                         'libhybrid-pq-cp-abe.dylib' if sys.platform == 'darwin' else
                         'libhybrid-pq-cp-abe.so')
LIBRARY = Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith('-') else DEFAULT
P, N, B = c.c_void_p, c.c_size_t, c.c_char_p
OUT = [c.POINTER(P), c.POINTER(N)]


class CompositeSignatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dll_directory = os.add_dll_directory(str(LIBRARY.parent)) if os.name == 'nt' else None
        cls.lib = c.CDLL(str(LIBRARY))
        cls.lib.composite_signature_generate_keypair.argtypes = [c.c_int, *OUT, c.POINTER(P)]
        cls.lib.digital_signature_generate_keypair.argtypes = [c.c_int, *OUT, c.POINTER(P)]
        cls.lib.composite_signature_key_free.argtypes = [P]
        cls.lib.composite_signature_key_free.restype = None
        cls.lib.freeBuffer.argtypes = [P]
        cls.lib.freeBuffer.restype = None
        cls.lib.ml_dsa_verify.argtypes = [c.c_int, B, N, B, N, B, N]
        cls.lib.digital_signature_sign.argtypes = [P, B, N, B, N, *OUT]
        cls.lib.digital_signature_verify.argtypes = [c.c_int, B, N, B, N, B, N, B, N]
        for name in ['sign', 'sign_prehashed']:
            fn = getattr(cls.lib, 'composite_signature_' + name)
            fn.argtypes = [P, B, N, B, N, *OUT]
        for name in ['verify', 'verify_prehashed']:
            fn = getattr(cls.lib, 'composite_signature_' + name)
            fn.argtypes = [c.c_int, B, N, B, N, B, N, B, N]
        cls.vectors = json.loads((ROOT / 'tests/fixtures/composite-rfc10073.json').read_text())

    def keypair(self, algorithm):
        pk, size, key = P(), N(), P()
        self.assertEqual(self.lib.digital_signature_generate_keypair(algorithm, c.byref(pk), c.byref(size), c.byref(key)), 0)
        try:
            public = c.string_at(pk, size.value)
        finally:
            self.lib.freeBuffer(pk)
        self.addCleanup(self.lib.composite_signature_key_free, key)
        return public, key

    def sign(self, key, message, context=b'', prehashed=False):
        result, size = P(), N()
        fn = self.lib.composite_signature_sign_prehashed if prehashed else self.lib.digital_signature_sign
        self.assertEqual(fn(key, message, len(message), context, len(context), c.byref(result), c.byref(size)), 0)
        try:
            return c.string_at(result, size.value)
        finally:
            self.lib.freeBuffer(result)

    def verify(self, algorithm, public, message, signature, context=b'', prehashed=False):
        fn = self.lib.composite_signature_verify_prehashed if prehashed else self.lib.digital_signature_verify
        return fn(algorithm, message, len(message), context, len(context), signature, len(signature), public, len(public))

    def test_published_rfc_vectors(self):
        message, context = (base64.b64decode(self.vectors[k], validate=True) for k in ['m', 'ctx'])
        for vector in self.vectors['tests']:
            algorithm = vector['algorithm']
            public = base64.b64decode(vector['pk'], validate=True)
            for field, ctx in [('s', b''), ('sWithContext', context)]:
                with self.subTest(algorithm=algorithm, field=field):
                    signature = base64.b64decode(vector[field], validate=True)
                    self.assertEqual(self.verify(algorithm, public, message, signature, ctx), 0)
                    if algorithm < 4:
                        digest = hashlib.shake_256(message).digest(64) if algorithm == 2 else hashlib.sha512(message).digest()
                        self.assertEqual(self.verify(algorithm, public, digest, signature, ctx, True), 0)
                    self.assertNotEqual(self.verify(algorithm, public, message, signature, ctx + b'!'), 0)

    def test_fresh_keys_and_both_components(self):
        for algorithm, pq_size, traditional in [(0,2420,64),(1,3309,64),(2,4627,114),(3,4627,104),
                                                (44,2420,0),(65,3309,0),(87,4627,0)]:
            public, key = self.keypair(algorithm)
            other_public, _ = self.keypair(algorithm)
            for message in [b'', b'pdf\x00\xff bytes']:
                for context in [b'', b'application', bytes(range(255))]:
                    signature = self.sign(key, message, context)
                    if algorithm == 3:
                        self.assertTrue(pq_size + 8 <= len(signature) <= pq_size + traditional)
                    else:
                        self.assertEqual(len(signature), pq_size + traditional)
                    self.assertEqual(self.verify(algorithm, public, message, signature, context), 0)
                    self.assertNotEqual(self.verify(algorithm, other_public, message, signature, context), 0)
                    self.assertNotEqual(self.verify(algorithm, public, message + b'!', signature, context), 0)
                    self.assertNotEqual(self.verify(algorithm, public, message, signature[:-1], context), 0)
                    for position in ([0, pq_size, len(signature) - 1] if traditional else [0, len(signature) - 1]):
                        altered = bytearray(signature)
                        altered[position] ^= 1
                        self.assertNotEqual(self.verify(algorithm, public, message, bytes(altered), context), 0)

    def test_prehashed_is_not_double_hashed(self):
        for algorithm in [0, 1, 2, 3]:
            public, key = self.keypair(algorithm)
            message, context = b'CMS signed attributes', b''
            digest = hashlib.shake_256(message).digest(64) if algorithm == 2 else hashlib.sha512(message).digest()
            signature = self.sign(key, digest, context, True)
            self.assertEqual(self.verify(algorithm, public, message, signature, context), 0)
            self.assertEqual(self.verify(algorithm, public, digest, signature, context, True), 0)
            self.assertNotEqual(self.verify(algorithm, public, digest, signature, context), 0)

    def test_invalid_input_and_failed_output(self):
        public, key = self.keypair(1)
        for data, context in [(bytes(63), b''), (bytes(65), b''), (bytes(64), bytes(256))]:
            output, size = P(), N(99)
            status = self.lib.composite_signature_sign_prehashed(key, data, len(data), context, len(context), c.byref(output), c.byref(size))
            self.assertEqual(status, -5)
            self.assertFalse(output.value)
            self.assertEqual(size.value, 0)
        for algorithm in [-1, 4, 99]:
            output, size, handle = P(), N(99), P()
            self.assertEqual(self.lib.composite_signature_generate_keypair(algorithm, c.byref(output), c.byref(size), c.byref(handle)), -5)
            self.assertFalse(output.value)
            self.assertFalse(handle.value)
            self.assertEqual(size.value, 0)
        signature = self.sign(key, b'data')
        self.assertEqual(self.verify(1, public[:-1], b'data', signature), -2)
        self.assertEqual(self.verify(1, public, b'data', signature[:-1]), -9)
        self.lib.composite_signature_key_free(None)

    def test_pure_mldsa_interoperability_and_mode_separation(self):
        for algorithm in [44, 65, 87]:
            public, key = self.keypair(algorithm)
            message = b'pure ML-DSA signed attributes'
            signature = self.sign(key, message)
            self.assertEqual(self.lib.ml_dsa_verify(algorithm, message, len(message), signature, len(signature), public, len(public)), 0)
            self.assertNotEqual(self.verify(algorithm, public, hashlib.sha512(message).digest(), signature), 0)
            out, size = P(), N(99)
            self.assertEqual(self.lib.composite_signature_sign_prehashed(key, bytes(64), 64, None, 0, c.byref(out), c.byref(size)), -5)
            self.assertFalse(out.value)
            self.assertEqual(size.value, 0)
            self.assertEqual(self.lib.composite_signature_generate_keypair(algorithm, c.byref(out), c.byref(size), c.byref(P())), -5)

    def test_ecdsa_der_and_public_point(self):
        public, key = self.keypair(3)
        signature = self.sign(key, b'message')
        self.assertNotEqual(self.verify(3, public, b'message', signature + b'\0'), 0)
        for point in [bytes(97), b'\x04' + bytes(96), b'\x03' + public[-96:]]:
            self.assertNotEqual(self.verify(3, public[:2592] + point, b'message', signature), 0)
        # Reject non-minimal DER long-form lengths, even if r and s are unchanged.
        der = signature[4627:]
        self.assertNotEqual(self.verify(3, public, b'message', signature[:4627] + b'\x30\x81' + der[1:]), 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
