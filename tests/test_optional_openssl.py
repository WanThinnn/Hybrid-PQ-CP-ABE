# SPDX-License-Identifier: Apache-2.0
"""Test optional external-tool detection and native-suite continuation without builds."""
import base64
import contextlib
import importlib.util
import io
import os
import shutil
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = load("openssl_check_test", "scripts/check-openssl.py")
interop = load("pfx_interop_test", "tests/test_pfx_openssl_interop.py")


class OptionalOpenSSLTests(unittest.TestCase):
    def test_wasm_external_tool_policy_without_openssl(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js unavailable for WASM external-tool policy test")
        script = ROOT / "tests/wasm/openssl-interop.mjs"
        env = dict(os.environ, PATH="", HCPABE_REQUIRE_OPENSSL_TESTS="0")
        optional = subprocess.run([node, str(script)], env=env, capture_output=True,
                                  text=True, timeout=30)
        self.assertEqual(optional.returncode, 0, optional.stderr)
        self.assertIn("SKIP WASM OpenSSL", optional.stdout)
        env["HCPABE_REQUIRE_OPENSSL_TESTS"] = "1"
        required = subprocess.run([node, str(script)], env=env, capture_output=True,
                                  text=True, timeout=30)
        self.assertNotEqual(required.returncode, 0)
        self.assertIn("interoperability is required", required.stderr)

    def test_check_command_without_openssl_reports_skip_and_succeeds(self):
        env = dict(os.environ, PATH="", HCPABE_REQUIRE_OPENSSL_TESTS="0")
        result = subprocess.run([sys.executable, str(ROOT / "scripts/check-openssl.py")],
                                env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("[SKIP]", result.stdout)
        env["HCPABE_REQUIRE_OPENSSL_TESTS"] = "1"
        result = subprocess.run([sys.executable, str(ROOT / "scripts/check-openssl.py")],
                                env=env, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires OpenSSL", result.stderr)

    def test_missing_binary_is_optional(self):
        with patch.object(check.shutil, "which", return_value=None):
            executable, detail = check.probe_openssl()
        self.assertIsNone(executable)
        self.assertIn("not found", detail)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            check.report_openssl(executable, detail)
        self.assertIn("[SKIP]", output.getvalue())
        self.assertIn("SDK/RFC tests remain enabled", output.getvalue())

    def probe(self, responses):
        with patch.object(check.shutil, "which", return_value="openssl"), \
                patch.object(check.subprocess, "run", side_effect=responses):
            return check.probe_openssl()

    def result(self, text, code=0):
        return subprocess.CompletedProcess([], code, text, "")

    def test_old_version_without_pbmac1_is_skipped(self):
        executable, detail = self.probe([self.result("OpenSSL 3.0"), self.result("-export")])
        self.assertIsNone(executable)
        self.assertIn("PBMAC1", detail)

    def test_missing_mldsa_is_skipped(self):
        executable, detail = self.probe([self.result("OpenSSL 3.6"),
                                       self.result("-pbmac1_pbkdf2"), self.result("RSA")])
        self.assertIsNone(executable)
        self.assertIn("ML-DSA", detail)

    def test_supported_tool_is_enabled(self):
        executable, _ = self.probe([self.result("OpenSSL 3.6"),
                                   self.result("-pbmac1_pbkdf2"), self.result("ML-DSA-65")])
        self.assertEqual(executable, "openssl")

    def test_broken_or_timed_out_tool_is_skipped(self):
        for response in (OSError("cannot execute"), subprocess.TimeoutExpired("openssl", 15),
                         self.result("", 1)):
            with self.subTest(response=response):
                self.assertIsNone(self.probe([response])[0])

    def test_ci_must_explicitly_require_openssl(self):
        with patch.dict(os.environ, {"CI": "true", "HCPABE_REQUIRE_OPENSSL_TESTS": "0"}):
            self.assertFalse(check.require_openssl())
        with patch.dict(os.environ, {"HCPABE_REQUIRE_OPENSSL_TESTS": "1"}):
            self.assertTrue(check.require_openssl())
            with patch.object(interop.openssl_check, "probe_openssl", return_value=(None, "missing")), \
                    patch.object(sys, "argv", ["test", "unused-helper"]), \
                    contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, "requires OpenSSL"):
                    interop.main()

    def test_missing_openssl_still_runs_all_sdk_and_rfc_cases(self):
        fixture = base64.b64decode((ROOT / "tests/fixtures/rfc9879/a1.b64").read_bytes())
        pfx = interop.sequence(fixture)
        mac_data = interop.sequence(pfx[2][2])
        digest = interop.sequence(mac_data[0][2])
        alg = interop.sequence(digest[0][2])
        parameters = interop.sequence(alg[1][2])
        kdf = interop.sequence(parameters[0][2])
        params = interop.sequence(kdf[1][2])
        commands = []

        def native_run(args, **kwargs):
            self.assertEqual(Path(args[0]).name, "unused-helper")
            commands.append(args)
            command, path = args[1], Path(args[2])
            password = Path(args[3]).read_bytes()
            if command == "export" and not password.startswith(b"\xef\xbb\xbf"):
                path.mkdir()
                for name in ("sdk.p12", "sdk-custom.p12"):
                    (path / name).write_bytes(fixture)
            valid = ((command == "export" and not password.startswith(b"\xef\xbb\xbf"))
                     or (command == "verify-mac" and path.name in ("a1.p12", "ignored-outer.p12"))
                     or (command == "import" and path.name == "ignored-outer.p12"))
            return subprocess.CompletedProcess(args, 0 if valid else 1, b"", b"")

        output = io.StringIO()
        with patch.dict(os.environ, {"HCPABE_REQUIRE_OPENSSL_TESTS": "0"}), \
                patch.object(interop.openssl_check, "probe_openssl", return_value=(None, "missing")), \
                patch.object(sys, "argv", ["test", "unused-helper"]), \
                patch.object(interop.subprocess, "run", side_effect=native_run), \
                patch.object(interop, "inspect_export", return_value=(pfx, mac_data, digest, alg, parameters, kdf, params)), \
                contextlib.redirect_stdout(output):
            interop.main()
        self.assertIn("OpenSSL interoperability: SKIPPED", output.getvalue())
        self.assertEqual(sum(args[1] == "verify-mac" and Path(args[2]).name.startswith("a") for args in commands), 6)
        self.assertEqual(sum(args[1] == "export" for args in commands), 4)
        self.assertEqual(sum(args[1] == "import" and Path(args[4]).name == "wrong-import"
                             for args in commands), 2)
        self.assertEqual(sum(Path(args[2]).name == "tampered.p12" for args in commands), 2)
        self.assertEqual(sum(Path(args[2]).name == "missing-length.p12" for args in commands), 2)
        self.assertEqual(sum(Path(args[2]).name == "tampered.p12" for args in commands), 2)
        self.assertEqual(sum(Path(args[2]).name == "truncated.p12" for args in commands), 2)
        self.assertEqual(sum(args[1] == "import" and Path(args[2]).name == "sdk.p12" for args in commands), 2)

    def test_sdk_failure_is_not_hidden_when_openssl_is_missing(self):
        with patch.dict(os.environ, {"HCPABE_REQUIRE_OPENSSL_TESTS": "0"}), \
                patch.object(interop.openssl_check, "probe_openssl", return_value=(None, "missing")), \
                patch.object(sys, "argv", ["test", "unused-helper"]), \
                patch.object(interop.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, b"", b"")), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(AssertionError, "Unexpected exit"):
                interop.main()


if __name__ == "__main__":
    unittest.main()
