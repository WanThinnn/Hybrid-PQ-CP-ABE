# SPDX-License-Identifier: Apache-2.0
"""Offline workflow wiring checks; no actions, builds or publish calls are run."""
from pathlib import Path
import re
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


class WorkflowCompatibility(unittest.TestCase):
    def test_wasm_build_is_parallel_and_native_interop_still_gates_publication(self):
        config = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8'))
        jobs = config['jobs']
        self.assertEqual(jobs['build-wasm']['needs'], 'license-compliance')
        self.assertFalse(any('native-signature-interop-' in step.get('with', {}).get('name', '')
                             for step in jobs['build-wasm']['steps']))
        interop = jobs['verify-wasm-interop']
        self.assertEqual(set(interop['needs']), {'license-compliance', 'build', 'build-wasm'})
        self.assertEqual(interop['env']['HCPABE_REQUIRE_NATIVE_INTEROP'], '1')
        self.assertEqual(interop['env']['HCPABE_REQUIRE_OPENSSL_TESTS'], '1')
        downloads = [step['with'] for step in interop['steps']
                     if step.get('uses', '').startswith('actions/download-artifact@')]
        self.assertEqual({step['name'] for step in downloads}, {
            'release-wasm-v${{ needs.license-compliance.outputs.version }}',
            'native-signature-interop-v${{ needs.license-compliance.outputs.version }}',
        })
        self.assertTrue(all('run-id' not in step and 'repository' not in step for step in downloads))
        steps = interop['steps']
        checksum = next(i for i, step in enumerate(steps)
                        if 'sha256sum --strict -c SHA256SUMS.txt' in step.get('run', ''))
        verify = next(i for i, step in enumerate(steps)
                      if "['verify_wasm_runtime']" in step.get('run', ''))
        self.assertLess(checksum, verify)
        self.assertNotIn('continue-on-error', interop)
        self.assertNotIn('if', interop)
        for step in steps:
            self.assertNotIn('continue-on-error', step)
        self.assertIn('verify-wasm-interop', jobs['publish']['needs'])

    def test_cryptopp_source_package_is_checked_before_native_builds(self):
        config = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8'))
        steps = config['jobs']['license-compliance']['steps']
        source_check = next(step for step in steps
                            if 'python scripts/check-cryptopp-layout.py' in step.get('run', ''))
        self.assertIn('python tests/test_cryptopp_source_package.py', source_check['run'])
        self.assertNotIn('continue-on-error', source_check)
        self.assertEqual(config['jobs']['build']['needs'], 'license-compliance')
        vault = yaml.safe_load((ROOT / '.github/workflows/publish-vault.yml').read_text(encoding='utf-8'))
        steps = vault['jobs']['build']['steps']
        source_check = next(i for i, step in enumerate(steps)
                            if 'python scripts/check-cryptopp-layout.py' in step.get('run', ''))
        build = next(i for i, step in enumerate(steps) if 'make deps' in step.get('run', ''))
        self.assertLess(source_check, build)
        self.assertIn('python tests/test_cryptopp_source_package.py', steps[source_check]['run'])

    def test_release_preflight_requires_make_for_prebuilt_test_graph_regression(self):
        config = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8'))
        step = next(step for step in config['jobs']['license-compliance']['steps']
                    if 'python tests/test_unified_test_target.py' in step.get('run', ''))
        self.assertNotIn('continue-on-error', step)
        self.assertLess(step['run'].index('make --version'),
                        step['run'].index('python tests/test_unified_test_target.py'))

    def test_windows_runs_real_powershell_cache_regression(self):
        config = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8'))
        step = next(step for step in config['jobs']['build']['steps']
                    if step.get('name') == 'Build and test MSVC libraries')
        command = '& python tests/test_native_dependency_cache.py'
        self.assertEqual(step['if'], "runner.os == 'Windows'")
        self.assertEqual(step['shell'], 'pwsh')
        self.assertIn(command + '\nif ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }', step['run'])
        self.assertLess(step['run'].index(command), step['run'].index('& make deps'))

    def test_cryptopp_validator_and_vectors_follow_native_builds_and_retain_evidence(self):
        config = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8'))
        steps = config['jobs']['build']['steps']
        unix_build = next(i for i, step in enumerate(steps) if step.get('name') == 'Build and test Unix libraries')
        unix_tests = next(i for i, step in enumerate(steps)
                          if 'scripts/test-cryptopp.py --platform ${{ matrix.platform }}' in step.get('run', ''))
        self.assertLess(unix_build, unix_tests)
        self.assertEqual(steps[unix_tests]['if'], "runner.os != 'Windows'")
        self.assertNotIn('continue-on-error', steps[unix_tests])
        windows = next(step for step in steps if step.get('name') == 'Build and test MSVC libraries')
        command = '& python scripts/test-cryptopp.py --platform windows --jobs 4'
        self.assertIn(command + '\nif ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }', windows['run'])
        self.assertLess(windows['run'].index('& make -j4'), windows['run'].index(command))
        evidence = next(step for step in steps if step.get('name') == 'Retain Crypto++ test executable and logs')
        self.assertEqual(evidence['if'], 'always()')
        self.assertIn('cryptest.exe', evidence['with']['path'])
        self.assertIn('*.log', evidence['with']['path'])
        self.assertIn('/TestData/', evidence['with']['path'])
        self.assertIn('/TestVectors/', evidence['with']['path'])
        regressions = '\n'.join(step.get('run', '') for step in config['jobs']['license-compliance']['steps'])
        self.assertIn('python tests/test_cryptopp_test_runner.py', regressions)

    def test_final_linux_sdk_and_wheels_keep_required_hardening_gates(self):
        release = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8'))
        steps = release['jobs']['build']['steps']
        elf = next(step for step in steps if 'check-elf-hardening.py' in step.get('run', ''))
        self.assertEqual(elf['if'], "runner.os == 'Linux'")
        self.assertNotIn('continue-on-error', elf)
        package = (ROOT / 'scripts/package-release.py').read_text()
        self.assertIn('linux-package-hardening.json', package)
        wheels = yaml.safe_load((ROOT / '.github/workflows/publish-pypi.yml').read_text(encoding='utf-8'))
        steps = wheels['jobs']['wheels']['steps']
        test = next(i for i, step in enumerate(steps) if 'bindings/python/verify_wheel.py' in step.get('run', ''))
        upload = next(i for i, step in enumerate(steps) if step.get('name') == 'Upload tested wheel')
        self.assertLess(test, upload)
        evidence = next(step for step in steps if step.get('name') == 'Retain final wheel hardening evidence')
        self.assertIn('always()', evidence['if'])
        verifier = (ROOT / 'bindings/python/verify_wheel.py').read_text()
        self.assertIn('scripts/check-wheel-hardening.py', verifier)
        self.assertLess(verifier.index('scripts/check-wheel-hardening.py'), verifier.index('[sys.executable, "-s", "-c", script'))

    def test_platform_mitigation_gates_remain_required(self):
        release = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8'))
        self.assertIs(release[True]['workflow_dispatch']['inputs']['windows_cet']['default'], False)
        steps = release['jobs']['build']['steps']
        pe = next(step for step in steps if 'check-windows-hardening.py' in step.get('run', ''))
        self.assertEqual(pe['if'], "runner.os == 'Windows'")
        self.assertNotIn('continue-on-error', pe)
        vault = yaml.safe_load((ROOT / '.github/workflows/publish-vault.yml').read_text(encoding='utf-8'))
        steps = vault['jobs']['build']['steps']
        gate = next(i for i, step in enumerate(steps) if 'check-elf-hardening.py' in step.get('run', ''))
        package = next(i for i, step in enumerate(steps) if '--vault --platform' in step.get('run', ''))
        self.assertLess(gate, package)
        self.assertNotIn('continue-on-error', steps[gate])

    def test_macos_binary_acceptance_runs_on_both_architectures_and_keeps_reports(self):
        config = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
        build = config['jobs']['build']
        architectures = {row['arch'] for row in build['strategy']['matrix']['include']
                         if row['platform'] == 'macos'}
        self.assertEqual(architectures, {'x86_64', 'arm64'})
        native = next(step for step in build['steps']
                      if step.get('run') == 'python tests/test_macos_hardening.py')
        self.assertEqual(native['if'], "runner.os == 'macOS'")
        self.assertNotIn('continue-on-error', native)
        evidence = next(step for step in build['steps']
                        if step.get('name') == 'Retain macOS hardening evidence')
        self.assertIn('always()', evidence['if'])
        self.assertIn('macos-*-hardening.json', evidence['with']['path'])
        self.assertIn('exports.txt', evidence['with']['path'])

    def test_wasm_and_npm_openssl_checks_are_required_before_packaging(self):
        for workflow, job_name, test_command in (
            ("release.yml", "build-wasm", "make wasm-test"),
            ("release.yml", "verify-wasm-interop", "['verify_wasm_runtime']"),
            ("publish-npm.yml", "pack", "bindings/npm/pack_release.py"),
        ):
            config = yaml.safe_load((ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8"))
            job = config["jobs"][job_name]
            self.assertEqual(job["env"]["HCPABE_REQUIRE_OPENSSL_TESTS"], "1")
            steps = job["steps"]
            setup = next(i for i, step in enumerate(steps)
                         if "brew install --force-bottle openssl@3" in step.get("run", ""))
            probe = next(i for i, step in enumerate(steps)
                         if step.get("run") == "python scripts/check-openssl.py")
            test = next(i for i, step in enumerate(steps) if test_command in step.get("run", ""))
            self.assertLess(setup, probe)
            self.assertLess(probe, test)
            self.assertNotIn("continue-on-error", steps[probe])
            self.assertNotIn("continue-on-error", steps[test])

    def test_wheel_interoperability_is_required_before_artifact_upload(self):
        config = yaml.safe_load((ROOT / ".github/workflows/publish-pypi.yml").read_text(encoding="utf-8"))
        job = config["jobs"]["wheels"]
        self.assertEqual(job["env"]["HCPABE_REQUIRE_OPENSSL_TESTS"], "1")
        steps = job["steps"]
        probe = next(i for i, step in enumerate(steps)
                     if step.get("run") == "python scripts/check-openssl.py")
        unix_setup = next(i for i, step in enumerate(steps)
                          if "brew install --force-bottle openssl@3" in step.get("run", ""))
        windows_setup = next(i for i, step in enumerate(steps)
                             if "mingw-w64-x86_64-openssl" in step.get("with", {}).get("install", ""))
        windows_path = next(i for i, step in enumerate(steps)
                            if "opensslBin" in step.get("run", ""))
        source_test = next(i for i, step in enumerate(steps)
                           if "test_offline_pki.py" in step.get("run", ""))
        installed_test = next(i for i, step in enumerate(steps)
                              if "bindings/python/verify_wheel.py" in step.get("run", ""))
        upload = next(i for i, step in enumerate(steps)
                      if step.get("uses", "").startswith("actions/upload-artifact@"))
        self.assertLess(unix_setup, probe)
        self.assertLess(windows_setup, windows_path)
        self.assertLess(windows_path, probe)
        self.assertLess(probe, source_test)
        self.assertLess(source_test, installed_test)
        self.assertLess(installed_test, upload)
        for index in (probe, source_test, installed_test):
            self.assertNotIn("continue-on-error", steps[index])
            self.assertNotIn("HCPABE_REQUIRE_OPENSSL_TESTS", steps[index].get("env", {}))

    def test_manual_builds_select_version_and_keep_artifacts(self):
        for name in ("release.yml", "publish-npm.yml", "publish-pypi.yml", "publish-vault.yml"):
            with self.subTest(workflow=name):
                config = yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))
                # PyYAML's YAML 1.1 loader reads the Actions key `on` as True.
                inputs = config[True]["workflow_dispatch"]["inputs"]
                self.assertEqual(inputs["version_file"]["options"], ["VERSION", "VERSION-DEV"])
                self.assertEqual(inputs["version_file"]["default"], "VERSION-DEV")
                if name != "release.yml":
                    self.assertIs(inputs["publish"]["default"], False)
                uploads = [step for job in config["jobs"].values() for step in job.get("steps", [])
                           if step.get("uses", "").startswith("actions/upload-artifact@")]
                self.assertTrue(uploads)
                for upload in uploads:
                    artifact = upload.get("with", {}).get("name", "")
                    if artifact.startswith(("release-", "npm-package", "python-wheel-", "vault-plugin-linux-")):
                        self.assertRegex(artifact, r"-v\$\{\{ .*\.outputs\.version \}\}$")
                if name in ("publish-npm.yml", "publish-pypi.yml"):
                    self.assertIn("sdk_run_id", inputs)
                    self.assertEqual(config["permissions"]["actions"], "read")

    def test_manual_sdk_build_does_not_publish_and_archives_use_selected_version(self):
        config = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
        self.assertEqual(config["jobs"]["publish"]["if"], "github.event_name != 'workflow_dispatch'")
        for job in ("build", "build-wasm"):
            steps = config["jobs"][job]["steps"]
            packaging = [step["run"] for step in steps
                         if "scripts/package-release.py --" in step.get("run", "")]
            self.assertTrue(packaging)
            self.assertTrue(all('--version' in command and '$VERSION_FILE' in command
                                for command in packaging))
            upload = next(step for step in steps if step.get("with", {}).get("name", "").startswith("release-"))
            self.assertIn("SHA256SUMS.txt", upload["with"]["path"])

    def test_every_package_publishing_job_requires_explicit_true(self):
        publishing = {
            "publish-npm.yml": ("publish",),
            "publish-pypi.yml": ("attach-wheels", "publish"),
            "publish-vault.yml": ("attach",),
        }
        for workflow, jobs in publishing.items():
            config = yaml.safe_load((ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8"))
            for name in jobs:
                with self.subTest(workflow=workflow, job=name):
                    job = config["jobs"][name]
                    self.assertIn("inputs.publish == true", job["if"])
                    self.assertTrue(job["needs"])

    def test_dependencies_outputs_and_local_commands_resolve(self):
        paths = list((ROOT / ".github/workflows").glob("*.yml"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(workflow=path.name):
                config = yaml.safe_load(path.read_text(encoding="utf-8"))
                jobs = config["jobs"]
                for name, job in jobs.items():
                    needs = job.get("needs", [])
                    if isinstance(needs, str):
                        needs = [needs]
                    self.assertTrue(set(needs) <= jobs.keys(), (path, name, needs))
                    steps = job.get("steps", [])
                    ids = {step["id"] for step in steps if "id" in step}
                    content = yaml.safe_dump(job)
                    for identifier in re.findall(r"\bsteps\.([\w-]+)\.outputs\.", content):
                        self.assertIn(identifier, ids, (path, name, identifier))
                    for dependency, output in re.findall(r"\bneeds\.([\w-]+)\.outputs\.([\w-]+)", content):
                        self.assertIn(dependency, needs, (path, name, dependency))
                        self.assertIn(output, jobs[dependency].get("outputs", {}), (path, dependency, output))
                    for step in steps:
                        command = step.get("run", "")
                        for source in re.findall(r"\b(?:python3?|node|bash)\s+((?:scripts|tests|bindings)/[\w./-]+\.(?:py|mjs|sh))", command):
                            self.assertTrue((ROOT / source).is_file(), (path, name, source))
                        for folder, pattern in re.findall(r"unittest discover -s ([\w/.-]+) -p ([\w.*-]+)", command):
                            self.assertTrue(list((ROOT / folder).glob(pattern)), (path, folder, pattern))


if __name__ == "__main__":
    unittest.main()
