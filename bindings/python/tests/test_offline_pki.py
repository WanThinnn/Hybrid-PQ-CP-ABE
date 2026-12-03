# SPDX-License-Identifier: Apache-2.0
"""Acceptance for standard key exchange and authenticated offline revocation.

Requires an SDK binary built from the updated sources. No network is used.
"""
from datetime import datetime, timezone
import importlib.util
import time
import unittest
from pathlib import Path
import subprocess
import tempfile

from pq_cp_abe import (SignatureKey, SignatureAlgorithm, RevocationStatus,
                       check_certificate_crl, verify_certificate_chain_with_crls)
from pq_cp_abe.utils.errors import AbeError


ROOT = Path(__file__).resolve().parents[3]
_OPENSSL_SPEC = importlib.util.spec_from_file_location(
    "pq_cp_abe_openssl_check", ROOT / "scripts" / "check-openssl.py"
)
openssl_check = importlib.util.module_from_spec(_OPENSSL_SPEC)
_OPENSSL_SPEC.loader.exec_module(openssl_check)


def der(tag, body):
    length = len(body)
    size = bytes([length]) if length < 128 else bytes([0x80 | ((length.bit_length() + 7) // 8)]) + length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag]) + size + body


def parts(encoded):
    offset = 0
    result = []
    while offset < len(encoded):
        start = offset
        tag, length = encoded[offset:offset + 2]
        offset += 2
        if length & 128:
            count = length & 127
            length = int.from_bytes(encoded[offset:offset + count], "big")
            offset += count
        result.append((tag, encoded[offset:offset + length], encoded[start:offset + length]))
        offset += length
    return result


def utc(seconds):
    return der(0x17, datetime.fromtimestamp(seconds, timezone.utc).strftime("%y%m%d%H%M%SZ").encode())


def make_crl(key, issuer, leaf, now, *, revoked=False, next_update=True, extra_extension=b""):
    ca = parts(parts(issuer)[0][1])[0]
    ca_fields = parts(ca[1])
    leaf_fields = parts(parts(parts(leaf)[0][1])[0][1])
    algorithm, name = ca_fields[2][2], ca_fields[5][2]
    body = der(2, b"\x01") + algorithm + name + utc(now - 30)
    if next_update:
        body += utc(now + 300)
    if revoked:
        body += der(0x30, der(0x30, leaf_fields[1][2] + utc(now - 60)))
    if extra_extension:
        body += der(0xa0, der(0x30, extra_extension))
    tbs = der(0x30, body)
    return der(0x30, tbs + algorithm + der(3, b"\0" + key.sign(tbs)))


class OfflinePki(unittest.TestCase):
    def test_openssl_pkcs8_and_pfx_interoperability(self):
        openssl, detail = openssl_check.probe_openssl()
        if not openssl:
            if openssl_check.require_openssl():
                self.fail(f"OpenSSL interoperability is required: {detail}")
            self.skipTest(detail)
        with tempfile.TemporaryDirectory() as directory, SignatureKey.generate(SignatureAlgorithm.ML_DSA_65) as key:
            root = Path(directory)
            def run(*args):
                return subprocess.run([openssl, *args], cwd=root, check=True, capture_output=True).stdout
            (root / "password").write_bytes(b"interop")
            (root / "key.der").write_bytes(key.export_pkcs8(password=b"interop"))
            run("pkey", "-inform", "DER", "-in", "key.der", "-passin", "file:password", "-out", "key.pem")
            spki = run("pkey", "-in", "key.pem", "-pubout", "-outform", "DER")
            self.assertEqual(parts(parts(spki)[0][1])[1][1], b"\0" + key.public_key)
            now = int(time.time())
            cert = key.issue_certificate("CN=Interop", not_before=now - 60, not_after=now + 3600)
            (root / "cert.der").write_bytes(cert)
            run("x509", "-inform", "DER", "-in", "cert.der", "-out", "cert.pem")
            (root / "sdk.p12").write_bytes(key.export_pkcs12(cert, password=b"interop"))
            run("pkcs12", "-in", "sdk.p12", "-passin", "file:password", "-noout")
            run("pkcs12", "-export", "-inkey", "key.pem", "-in", "cert.pem", "-passout", "file:password", "-out", "openssl.p12")
            with SignatureKey.from_pkcs12((root / "openssl.p12").read_bytes(), password=b"interop") as imported:
                self.assertEqual(imported.key.public_key, key.public_key)
                self.assertEqual(imported.certificate, cert)
            run("genpkey", "-algorithm", "ML-DSA-65", "-outform", "DER", "-out", "external.der")
            with SignatureKey.from_pkcs8((root / "external.der").read_bytes()) as imported:
                self.assertTrue(imported.verify(b"external", imported.sign(b"external"), imported.public_key, imported.algorithm))

    def test_pkcs8_default_and_password_exchange_all_algorithms(self):
        for algorithm in SignatureAlgorithm:
            with self.subTest(algorithm=algorithm), SignatureKey.generate(algorithm) as key:
                plain = key.export()
                self.assertEqual(plain[0], 0x30)
                self.assertEqual(plain, key.export_pkcs8())
                for password in (None, b"", "strongPassword1234".encode()):
                    encoded = key.export_pkcs8(password=password)
                    with SignatureKey.from_pkcs8(encoded, password=password or b"") as imported:
                        self.assertEqual(imported.public_key, key.public_key)
                        self.assertTrue(key.verify(b"exchange", imported.sign(b"exchange"), key.public_key, algorithm))
                        with SignatureKey.from_encoded(imported.export()) as reloaded:
                            self.assertEqual(reloaded.public_key, key.public_key)
                    if password is not None:
                        with self.assertRaises(AbeError):
                            SignatureKey.from_pkcs8(encoded, password=b"wrong")
                with self.assertRaises(AbeError):
                    SignatureKey.from_pkcs8(plain + b"\0")

    def test_pfx_authentication_and_key_certificate_match(self):
        now = int(time.time())
        for algorithm in SignatureAlgorithm:
            with self.subTest(algorithm=algorithm), SignatureKey.generate(algorithm) as key:
                cert = key.issue_certificate("CN=PFX", not_before=now - 60, not_after=now + 3600)
                for password in (b"", b"Secret", "p\u00e4ss-\U0001f512".encode("utf-8")):
                    pfx = key.export_pkcs12(cert, password=password)
                    with SignatureKey.from_pkcs12(pfx, password=password) as identity:
                        self.assertEqual(identity.certificate, cert)
                        self.assertEqual(identity.certificates, ())
                        self.assertEqual(identity.key.public_key, key.public_key)
                    with self.assertRaises(AbeError):
                        SignatureKey.from_pkcs12(pfx, password=b"wrong")
                    changed = bytearray(pfx)
                    changed[len(changed) // 2] ^= 1
                    with self.assertRaises(AbeError):
                        SignatureKey.from_pkcs12(bytes(changed), password=password)
                with SignatureKey.generate() as other:
                    with self.assertRaises(AbeError):
                        other.export_pkcs12(cert, password=b"pw")

    def test_pfx_mac_iteration_policy_and_password_encoding(self):
        now = int(time.time())
        with SignatureKey.generate() as key:
            cert = key.issue_certificate("CN=MAC Policy", not_before=now - 60, not_after=now + 3600)
            for invalid in (0, -1, 1000001, True, 1.5):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    key.export_pkcs12(cert, password=b"pw", mac_iterations=invalid)
            custom = key.export_pkcs12(cert, password=b"pw", mac_iterations=700000)
            with SignatureKey.from_pkcs12(custom, password=b"pw") as identity:
                self.assertEqual(identity.key.public_key, key.public_key)
            for invalid in (b"\xef\xbb\xbfpw", b"\xff", b"\xed\xa0\x80"):
                with self.subTest(password=invalid), self.assertRaises(AbeError):
                    key.export_pkcs12(cert, password=invalid)

    def test_crl_signatures_freshness_serials_and_chain(self):
        now = int(time.time())
        for algorithm in SignatureAlgorithm:
            with self.subTest(algorithm=algorithm), SignatureKey.generate(algorithm) as ca, SignatureKey.generate() as user:
                root = ca.issue_certificate("CN=CA", is_ca=True, not_before=now - 120, not_after=now + 3600)
                leaf = ca.issue_certificate("CN=User", subject_public_key=user.public_key,
                    subject_algorithm=user.algorithm, issuer_certificate=root, not_before=now - 120, not_after=now + 3600)
                good = make_crl(ca, root, leaf, now)
                revoked = make_crl(ca, root, leaf, now, revoked=True)
                self.assertEqual(check_certificate_crl(leaf, root, good, at=now), RevocationStatus.GOOD)
                self.assertEqual(check_certificate_crl(leaf, root, revoked, at=now), RevocationStatus.REVOKED)
                self.assertEqual(check_certificate_crl(leaf, root, good, at=now + 300), RevocationStatus.UNKNOWN)
                self.assertEqual(check_certificate_crl(leaf, root, b"", at=now), RevocationStatus.UNKNOWN)
                self.assertEqual(check_certificate_crl(leaf, root, make_crl(ca, root, leaf, now, next_update=False), at=now), RevocationStatus.UNKNOWN)
                self.assertEqual(verify_certificate_chain_with_crls(leaf, root, crls=[good], at=now), RevocationStatus.GOOD)
                self.assertEqual(verify_certificate_chain_with_crls(leaf, root, crls=[revoked], at=now), RevocationStatus.REVOKED)
                with self.assertRaises(AbeError):
                    verify_certificate_chain_with_crls(leaf, root, crls=[], at=now)
                with self.assertRaises(AbeError):
                    check_certificate_crl(leaf, root, good[:-1] + bytes([good[-1] ^ 1]), at=now)
                # Reject delta CRLs even when signed and marked noncritical.
                delta = der(0x30, der(6, b"\x55\x1d\x1b") + der(4, der(2, b"\x01")))
                with self.assertRaises(AbeError):
                    check_certificate_crl(leaf, root, make_crl(ca, root, leaf, now, extra_extension=delta), at=now)


if __name__ == "__main__":
    unittest.main()
