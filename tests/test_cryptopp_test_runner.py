# SPDX-License-Identifier: Apache-2.0
"""Check cryptest staging, library reuse and failure propagation without a build."""
import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('cryptopp_test_runner', ROOT / 'scripts/test-cryptopp.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class CryptoPPTestRunnerTests(unittest.TestCase):
    def test_copy_retains_warm_output_timestamp(self):
        with tempfile.TemporaryDirectory() as directory:
            source, output = Path(directory) / 'source', Path(directory) / 'output'
            source.write_bytes(b'synthetic archive')
            runner.copy_file(str(source), str(output))
            before = output.stat().st_mtime_ns
            runner.copy_file(source, output)
            self.assertEqual(output.stat().st_mtime_ns, before)
            source.write_bytes(b'updated archive')
            runner.copy_file(source, output)
            self.assertEqual(output.read_bytes(), b'updated archive')

    def test_windows_links_matching_staged_archive_with_test_props(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'deps/lib/cryptopp/libcryptopp.lib'
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b'matching staged archive')
            output = root / 'output'
            output.mkdir()
            (output / 'cryptest.exe').write_bytes(b'synthetic executable')
            with patch.object(runner.shutil, 'which', return_value='msbuild'), patch.object(runner, 'run') as run:
                runner.build(SimpleNamespace(platform='windows', jobs=2), root / 'vendor', root / 'deps', output)
            self.assertEqual((output / 'cryptlib.lib').read_bytes(), archive.read_bytes())
            command = run.call_args.args[0]
            self.assertIn('/p:Configuration=Release', command)
            self.assertIn('/p:Platform=x64', command)
            self.assertTrue(any('cryptopp-test.props' in str(arg) for arg in command))

    def test_unix_reuses_archive_and_retains_hardening(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'vendor'
            source.mkdir()
            (source / 'GNUmakefile').write_text('synthetic makefile')
            archive = root / 'deps/lib/cryptopp/libcryptopp.a'
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b'matching staged archive')
            output = root / 'output'
            output.mkdir()
            def fake_make(command, cwd, log):
                self.assertIn('LIBOBJS=', command)
                self.assertIn('LINK_LIBRARY=libcryptopp.a', command)
                self.assertIn('CXXFLAGS=-DNDEBUG -O2 -fPIC -fstack-protector-strong', command)
                self.assertTrue(any('-Wl,-z,relro' in arg for arg in command))
                self.assertEqual((cwd / 'libcryptopp.a').read_bytes(), archive.read_bytes())
                (cwd / 'cryptest.exe').write_bytes(b'synthetic executable')
            with patch.object(runner.subprocess, 'check_output', return_value='-fstack-protector-strong'), patch.object(runner, 'run', side_effect=fake_make):
                runner.build(SimpleNamespace(platform='linux', jobs=2), source, root / 'deps', output)
            self.assertFalse((source / 'cryptest.exe').exists())
            self.assertEqual((output / 'cryptest.exe').read_bytes(), b'synthetic executable')

    def test_missing_archive_never_invokes_build(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(runner, 'run') as run:
            with self.assertRaises(FileNotFoundError):
                runner.build(SimpleNamespace(platform='windows', jobs=2), Path(directory), Path(directory), Path(directory))
            run.assert_not_called()

    def test_validation_failure_is_fatal_and_does_not_run_vectors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'vendor'
            for name in ('TestData', 'TestVectors'):
                (source / name).mkdir(parents=True)
                (source / name / 'fixture.txt').write_text('synthetic fixture')
            output = root / 'output'
            commands = []
            def fail_validation(command, cwd, log):
                commands.append(command)
                self.assertEqual(cwd, output)
                self.assertTrue((cwd / 'TestVectors/fixture.txt').is_file())
                raise RuntimeError('synthetic validation failure')
            argv = ['test-cryptopp.py', '--platform', 'windows', '--source-root', str(source),
                    '--deps-root', str(root / 'deps'), '--output-dir', str(output)]
            with patch.object(sys, 'argv', argv), patch.object(runner, 'build', return_value=output / 'cryptest.exe'), patch.object(runner, 'run', side_effect=fail_validation), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(runner.main(), 1)
            self.assertEqual(len(commands), 1)
            self.assertEqual(commands[0][-1], 'v')

    def test_nonzero_process_exit_is_not_ignored(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(runner.subprocess, 'run', return_value=subprocess.CompletedProcess(['cryptest'], 1)):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), self.assertRaisesRegex(RuntimeError, 'Exit 1'):
                runner.run(['cryptest'], Path(directory), Path(directory) / 'failure.log')


if __name__ == '__main__':
    unittest.main()
