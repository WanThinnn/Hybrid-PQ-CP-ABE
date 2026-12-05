# SPDX-License-Identifier: Apache-2.0
"""Guard the cross-platform, prebuilt-only make tests entry point without builds."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class UnifiedTestTarget(unittest.TestCase):
    def test_security_suite_is_in_the_existing_test_graph(self):
        source = (ROOT / "Makefile").read_text()
        self.assertRegex(source, r"(?m)^tests: test$")
        self.assertRegex(source, r"(?m)^test: test-signature-hardening test-security$")
        self.assertRegex(source, r"(?m)^test-security: test-pfx-interop \$\(COVERCRYPT_ENV_TEST\)$")
        self.assertRegex(source, r"(?m)^test-pfx-interop: \$\(PFX_INTEROP_TEST\)$")
        self.assertRegex(source, r"(?m)^all:.*\$\(PFX_INTEROP_TEST\)")
        self.assertEqual(len(re.findall(r"(?m)^\$\(PFX_INTEROP_TEST\):", source)), 2)

    def test_general_security_suite_uses_native_backed_python_tests_not_wasm_node_tests(self):
        source = (ROOT / "Makefile").read_text()
        recipe = re.search(r"(?m)^test-security: test-pfx-interop \$\(COVERCRYPT_ENV_TEST\)\n((?:\t[^\n]*\n)+)", source).group(1)
        self.assertIn("scripts/test-native-signatures.py", recipe)
        self.assertNotIn("test_password_file_readers.py", recipe)
        self.assertNotIn("tests/test_offline_pki_bindings.py", recipe)
        self.assertNotIn("node ", recipe)
        self.assertNotIn("tests/wasm/", recipe)

        native_runner = (ROOT / "scripts/test-native-signatures.py").read_text()
        native_cli = (ROOT / "tests/test_signature_cli_native.py").read_text()
        for required in ("test_modern_api.py", "test_oop.py", "test_cli_61.py", "test_offline_pki.py"):
            self.assertIn(f'"{required}"', native_runner)
        self.assertIn('"tests/test_signature_cli_native.py"', native_runner)
        self.assertIn('"tests/signature_acceptance.py"', native_runner)
        self.assertIn('"--password-file"', native_cli)
        self.assertIn('"signature_export_pkcs12"', native_cli)

    def test_runtime_gates_reject_shallow_or_source_only_crypto_checks(self):
        wasm = (ROOT / "Makefile.wasm").read_text()
        release = (ROOT / ".github/workflows/release.yml").read_text()
        npm = (ROOT / ".github/workflows/publish-npm.yml").read_text()
        pypi = (ROOT / ".github/workflows/publish-pypi.yml").read_text()
        package = (ROOT / "scripts/package-release.py").read_text()
        npm_package = (ROOT / "bindings/npm/pack_release.py").read_text()
        wasm_cli = (ROOT / "tests/wasm/cli.mjs").read_text()
        shallow_name = "smo" + "ke"
        source_only_pki = "offline-pki-" + "bindings.mjs"
        source_only_password = "password-" + "file.mjs"

        self.assertIn("tests/wasm/runtime-exports.mjs", wasm)
        self.assertIn("tests/wasm/key-formats.mjs", wasm)
        self.assertIn("tests/wasm/offline-pki.mjs", wasm)
        self.assertIn("tests/wasm/key-formats.mjs", package)
        self.assertIn("tests/wasm/offline-pki.mjs", package)
        self.assertIn("tests/wasm/key-formats.mjs", npm_package)
        self.assertIn("tests/wasm/offline-pki.mjs", npm_package)
        for source in (wasm, package, npm_package):
            self.assertIn("tests/wasm/openssl-interop.mjs", source)
            self.assertIn("tests/wasm/resource-limits.mjs", source)
            self.assertIn("scripts/wasm-hardening.py", source)
        self.assertIn("tests/cpp/cryptopp_dll_runtime_test.cpp", release)
        self.assertIn("native-signature-interop-v", release)
        self.assertIn("build/tmp/pdf-signature-native.json", release)
        self.assertIn("needs: [license-compliance, build]", release)
        self.assertIn("HCPABE_REQUIRE_NATIVE_INTEROP", release)
        self.assertIn("'--password-file'", wasm_cli)
        self.assertIn("'signature_export_pkcs12'", wasm_cli)

        forbidden_paths = (
            ROOT / ("tests/native_build_" + shallow_name + ".py"),
            ROOT / ("tests/wasm/" + shallow_name + ".mjs"),
            ROOT / ("tests/cpp/cryptopp_dll_" + shallow_name + ".cpp"),
            ROOT / ("tests/wasm/" + source_only_pki),
            ROOT / ("tests/wasm/" + source_only_password),
            ROOT / "tests/test_password_file_readers.py",
        )
        for path in forbidden_paths:
            self.assertFalse(path.exists(), path)

        for source in (wasm, release, npm, pypi, package, npm_package):
            self.assertNotIn(shallow_name, source.lower())
            self.assertNotIn(source_only_pki, source)
            self.assertNotIn(source_only_password, source)
            self.assertNotIn("test_password_file_readers.py", source)

    def test_test_recipe_does_not_build_or_delegate_to_windows(self):
        source = (ROOT / "Makefile").read_text()
        recipe = re.search(r"(?m)^test-pfx-interop: \$\(PFX_INTEROP_TEST\)\n((?:\t[^\n]*\n)+)", source).group(1)
        self.assertIn("scripts/check-build-artifacts.py", recipe)
        self.assertIn("tests/test_pfx_openssl_interop.py", recipe)
        for forbidden in ("cl.exe", "$(CXX)", "$(MAKE)", ".cmd", "mkdir", "clean"):
            self.assertNotIn(forbidden, recipe)


if __name__ == "__main__":
    unittest.main()
