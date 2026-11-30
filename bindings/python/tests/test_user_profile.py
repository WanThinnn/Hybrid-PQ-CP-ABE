# SPDX-License-Identifier: Apache-2.0
import base64
from pathlib import Path
import tempfile
import unittest

from pq_cp_abe import UserProfile, SignatureAlgorithm, ml_dsa_verify


class UserProfileTests(unittest.TestCase):
    def test_create_reload_and_lifetime(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp) / 'user'
            with UserProfile.create(directory, b'ABE user buffer', SignatureAlgorithm.ML_DSA_44) as user:
                public = user.public_key
                self.assertEqual(user.algorithm, SignatureAlgorithm.ML_DSA_44)
                self.assertTrue(ml_dsa_verify(b'document', user.sign(b'document'), public, parameter_set=44))
                self.assertEqual(base64.b64decode((directory / 'user.key').read_bytes()), b'ABE user buffer')
            user.close()  # Idempotent, no double free.
            for action in [lambda: user.sign(b'x'), lambda: user.public_key, lambda: user.decrypt(b'x')]:
                with self.assertRaises(ValueError):
                    action()
            with UserProfile(directory) as reloaded:
                self.assertEqual(reloaded.public_key, public)
                self.assertTrue(ml_dsa_verify(b'document', reloaded.sign(b'document'), public, parameter_set=44))

    def test_user_profiles_have_independent_keys(self):
        with tempfile.TemporaryDirectory() as temp:
            with UserProfile.create(Path(temp) / 'alice', b'abe') as alice, \
                    UserProfile.create(Path(temp) / 'bob', b'abe') as bob:
                signature = alice.sign(b'document')
                self.assertNotEqual(alice.public_key, bob.public_key)
                self.assertFalse(ml_dsa_verify(b'document', signature, bob.public_key))

    def test_invalid_algorithm_creates_no_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp) / 'user'
            with self.assertRaises(ValueError):
                UserProfile.create(directory, b'abe', 999)
            self.assertFalse(directory.exists())


if __name__ == '__main__':
    unittest.main()
