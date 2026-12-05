# SPDX-License-Identifier: Apache-2.0
"""Guard the cross-platform, prebuilt-only make tests entry point without builds."""
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
MAKE = shutil.which('make')
HOST_PLATFORM = {'win32': 'windows', 'linux': 'linux', 'darwin': 'macos'}.get(sys.platform)


@unittest.skipUnless(MAKE, 'GNU Make required for the actual test-target graph regression')
class PrebuiltOnlyTestGraph(unittest.TestCase):
    def test_foreign_recipes_are_rejected_before_launching_make(self):
        # A Linux CI runner has no cmd.exe; Windows likewise cannot execute
        # arbitrary Unix recipes. Foreign graphs are only safe to dry-run.
        for host in ('windows', 'linux', 'macos'):
            for platform in ('windows', 'linux', 'macos'):
                if platform == host:
                    continue
                with self.subTest(host=host, platform=platform):
                    with patch(f'{__name__}.HOST_PLATFORM', host), patch('subprocess.run') as run:
                        with self.assertRaisesRegex(ValueError, 'dry-run only'):
                            self.make(platform, 'test-pfx-interop', dry_run=False)
                        run.assert_not_called()

    def make(self, platform, target, dry_run=True):
        if not dry_run and platform != HOST_PLATFORM:
            raise ValueError('Foreign platform recipes are dry-run only')
        # Missing artifacts force traversal through every build prerequisite.
        # Dry-run the real graph so a regression never launches real builders.
        with tempfile.TemporaryDirectory(prefix='native-test-graph-') as directory:
            command = [MAKE, '--no-print-directory', '-j8']
            if dry_run:
                command.append('-n')
            command += [target, f'BUILD_ROOT={Path(directory).as_posix()}',
                        f'PLATFORM={platform}', 'COMPILER=msvc' if platform == 'windows' else 'COMPILER=gcc',
                        # Prevent parse-time compiler probes while inspecting
                        # foreign platform graphs on this host. No WSL/toolchain.
                        'LINUX_CXX_HARDENING=-fstack-protector-strong',
                        'MACOS_CXX_HARDENING=-fstack-protector-strong']
            env = {key: value for key, value in os.environ.items()
                   if key not in ('MAKEFLAGS', 'MFLAGS', 'MAKELEVEL')}
            env['PYTHONUTF8'] = '1'
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                                    encoding='utf-8', errors='replace', timeout=30,
                                    env=env)
            return result

    def test_native_test_entrypoints_never_schedule_builders(self):
        for platform in ('windows', 'linux', 'macos'):
            for target in ('test', 'tests', 'test-security', 'test-pfx-interop',
                           'test-signature-hardening', 'test-composite'):
                with self.subTest(platform=platform, target=target):
                    result = self.make(platform, target)
                    output = result.stdout + result.stderr
                    forbidden = [line for line in output.splitlines() if
                                 'scripts/build-deps.' in line or
                                 'scripts/generate-version-header.py' in line or
                                 'scripts/merge-static' in line or
                                 re.search(r'(?:^|\s)(?:cl\.exe|g\+\+|clang\+\+|msbuild|cmake|cargo|rustc|lib\.exe)(?:\s|$)', line)]
                    self.assertFalse(forbidden, '\n'.join(forbidden[:5]))
                    self.assertEqual(result.returncode, 0, output[-2000:])

    @unittest.skipUnless(HOST_PLATFORM, 'Native recipe execution requires a supported host')
    def test_missing_artifacts_fail_without_starting_dependency_builds(self):
        # Only execute after checking the graph is safe: never run a builder
        # against the user's real dependency stage even if this test regresses.
        # CI runs this suite on each native runner; other platforms' graphs
        # remain covered above without invoking their host-specific shells.
        preview = self.make(HOST_PLATFORM, 'test-pfx-interop')
        self.assertEqual(preview.returncode, 0, preview.stdout + preview.stderr)
        self.assertNotIn('scripts/build-deps.', preview.stdout + preview.stderr)
        result = self.make(HOST_PLATFORM, 'test-pfx-interop', dry_run=False)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Missing build artifacts:', output)
        self.assertIn("Run 'make' first", output)
        self.assertNotIn('Dependency build starting', output)


class UnifiedTestTarget(unittest.TestCase):
    def test_security_suite_is_in_the_existing_test_graph(self):
        source = (ROOT / "Makefile").read_text()
        self.assertRegex(source, r"(?m)^tests: test$")
        self.assertRegex(source, r"(?m)^test: test-signature-hardening test-security$")
        self.assertRegex(source, r"(?m)^test-security: test-pfx-interop$")
        self.assertRegex(source, r"(?m)^test-pfx-interop:$")
        self.assertRegex(source, r"(?m)^all:.*\$\(PFX_INTEROP_TEST\)")
        self.assertEqual(len(re.findall(r"(?m)^\$\(PFX_INTEROP_TEST\):", source)), 2)

    def test_general_security_suite_uses_native_backed_python_tests_not_wasm_node_tests(self):
        source = (ROOT / "Makefile").read_text()
        recipe = re.search(r"(?m)^test-security: test-pfx-interop\n((?:\t[^\n]*\n)+)", source).group(1)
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
        self.assertIn("needs: [license-compliance, build, build-wasm]", release)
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
        recipe = re.search(r"(?m)^test-pfx-interop:\n((?:\t[^\n]*\n)+)", source).group(1)
        self.assertIn("scripts/check-build-artifacts.py", recipe)
        self.assertIn("tests/test_pfx_openssl_interop.py", recipe)
        for forbidden in ("cl.exe", "$(CXX)", "$(MAKE)", ".cmd", "mkdir", "clean"):
            self.assertNotIn(forbidden, recipe)


if __name__ == "__main__":
    unittest.main()
