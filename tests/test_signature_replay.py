# SPDX-License-Identifier: Apache-2.0
"""Actual signatures plus durable/concurrent replay admission."""
import concurrent.futures
import importlib.util
from pathlib import Path
import tempfile
import unittest
import sqlite3

from pq_cp_abe import SignatureKey, AbeError

spec = importlib.util.spec_from_file_location("replay", Path(__file__).resolve().parents[1] /
                                            "examples/python/ciphertext_replay_guard.py")
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)


class ReplayTests(unittest.TestCase):
    def test_persistence_concurrency_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp, SignatureKey.generate(44) as key:
            db = Path(temp)/"replay.sqlite"
            fields = dict(tenant="department-a", audience="filing", request_id="ab"*16,
                          issued_at=1000, expires_at=1100)
            envelope = key.sign_ciphertext(b"opaque ciphertext", metadata=replay.request_metadata(**fields))
            guard = replay.ReplayGuard(db)
            # Invalid admission attempts cannot poison the valid ID.
            for changed in (dict(audience="other"), dict(tenant="other"), dict(request_id="cd"*16)):
                with self.assertRaises(AbeError):
                    guard.accept(envelope, key.public_key, 44, now=1000, **(fields | changed))
            with self.assertRaises(AbeError):
                guard.accept(envelope[:-1], key.public_key, 44, now=1000, **fields)
            for now in (900, 1131):
                with self.assertRaises(ValueError):
                    guard.accept(envelope, key.public_key, 44, now=now, **fields)
            def attempt(_):
                try:
                    return replay.ReplayGuard(db).accept(envelope, key.public_key, 44, now=1050, **fields)
                except ValueError:
                    return None
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(attempt, range(8)))
            self.assertEqual(results.count(b"opaque ciphertext"), 1)
            with self.assertRaises(ValueError):
                replay.ReplayGuard(db).accept(envelope, key.public_key, 44, now=1051, **fields)
            # Rotation does not reset the replay namespace.
            with SignatureKey.generate(65) as rotated:
                updated = rotated.sign_ciphertext(b"other", metadata=replay.request_metadata(**fields))
                with self.assertRaises(ValueError):
                    guard.accept(updated, rotated.public_key, 65, now=1051, **fields)
            with self.assertRaises(sqlite3.OperationalError):
                replay.ReplayGuard(Path(temp)/"missing"/"database")
            # Verification succeeding cannot bypass a failed admission store.
            guard.database=str(Path(temp)/"missing"/"database")
            with self.assertRaises(sqlite3.OperationalError):
                guard.accept(envelope,key.public_key,44,now=1051,**fields)

    def test_lifetime_and_metadata_validation(self):
        with tempfile.TemporaryDirectory() as temp, SignatureKey.generate(44) as key:
            fields = dict(tenant="a", audience="b", request_id="01"*16, issued_at=1, expires_at=1000)
            envelope = key.sign_ciphertext(b"ct", metadata=replay.request_metadata(**fields))
            with self.assertRaises(ValueError):
                replay.ReplayGuard(Path(temp)/"db").accept(envelope,key.public_key,44,now=100,**fields)
            for changed in (dict(request_id="bad"), dict(issued_at=True), dict(expires_at=0)):
                with self.assertRaises(ValueError):
                    replay.request_metadata(**(fields | changed))


if __name__ == "__main__":
    unittest.main(verbosity=2)
