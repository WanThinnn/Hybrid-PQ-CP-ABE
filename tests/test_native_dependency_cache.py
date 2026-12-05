"""Synthetic cache regressions; run during final security acceptance."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/native-dependency-cache.py'
POWERSHELL = shutil.which('powershell.exe') if os.name == 'nt' else None
spec = importlib.util.spec_from_file_location('native_cache', SCRIPT)
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)


class NativeDependencyCacheTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.base = self.root / 'build/deps/linux'
        self.patch_root = patch.object(cache, 'ROOT', self.root)
        self.patch_root.start()
        self.addCleanup(self.patch_root.stop)

    def write(self, name, data=b'abc'):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def invoke(self, action, name='rabe', context='input-v1', platform='linux'):
        with patch('sys.argv', [str(SCRIPT), action, platform, name, context]):
            cache.main()

    def test_cache_misses_warn_on_stdout_and_keep_rebuild_status_on_every_platform(self):
        for platform in ('windows', 'linux', 'macos'):
            for cause in ('missing-record', 'changed-input', 'modified-output', 'malformed-record'):
                with self.subTest(platform=platform, cause=cause):
                    base = self.root / 'build/deps' / platform
                    libraries = ('liboqs.lib', 'liboqs.dll', 'liboqs_import.lib') if platform == 'windows' else (
                        'liboqs.a', 'liboqs.dylib' if platform == 'macos' else 'liboqs.so')
                    for library in libraries:
                        self.write(f'build/deps/{platform}/lib/liboqs/{library}')
                    self.write(f'build/deps/{platform}/include/liboqs/oqs/oqs.h')
                    record = cache.record_path(base, 'liboqs')
                    self.invoke('record', name='liboqs', platform=platform)
                    context = 'input-v1'
                    if cause == 'missing-record':
                        record.unlink()
                    elif cause == 'changed-input':
                        context = 'input-v2'
                    elif cause == 'modified-output':
                        (base / 'lib/liboqs' / libraries[0]).write_bytes(b'changed')
                    else:
                        record.write_text('{invalid json', encoding='utf-8')
                    ready = self.write(f'build/deps/{platform}/lib/.ready')
                    stdout, stderr = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        with self.assertRaises(SystemExit) as result:
                            self.invoke('check', name='liboqs', context=context, platform=platform)
                    self.assertEqual(result.exception.code, 1)
                    self.assertTrue(stdout.getvalue().startswith(
                        f'WARNING: Dependency cache miss ({platform}/liboqs): '))
                    self.assertEqual(stderr.getvalue(), '')
                    self.assertFalse(ready.exists())

    def test_record_failure_is_not_downgraded_to_cache_warning(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            with self.assertRaises(FileNotFoundError):
                self.invoke('record', name='liboqs')
        self.assertEqual(stdout.getvalue(), '')

    @unittest.skipUnless(POWERSHELL, 'Windows PowerShell required for Boolean cache-result regression')
    def test_windows_cache_warning_does_not_turn_miss_into_truthy_result(self):
        # Run the real builder function and real Python helper in an isolated
        # checkout, with no dependency outputs and therefore a real cache miss.
        self.write('scripts/native-dependency-cache.py', SCRIPT.read_bytes())
        script = self.root / 'check.ps1'
        script.write_text(r'''
param([string]$BuildScript, [string]$Python)
$ErrorActionPreference = 'Stop'
$Tokens = $null
$ParseErrors = $null
$Ast = [System.Management.Automation.Language.Parser]::ParseFile($BuildScript, [ref]$Tokens, [ref]$ParseErrors)
if ($ParseErrors.Count) { throw ($ParseErrors | Out-String) }
$Function = $Ast.Find({ param($Node)
    $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $Node.Name -eq 'Test-DependencyCache'
}, $true)
if (-not $Function) { throw 'Cache-check function not found' }
. ([scriptblock]::Create($Function.Extent.Text))
function python { & $Python @args }
$Result = Test-DependencyCache 'liboqs' 'synthetic-fingerprint' @()
if ($Result -isnot [bool] -or $Result) { throw 'Cache warning changed a miss into a truthy result' }
if ($LASTEXITCODE -ne 1) { throw 'Cache miss lost its exit status' }
Write-Output 'PASS cache miss returns Boolean false'
''', encoding='utf-8')
        result = subprocess.run([POWERSHELL, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                                 '-File', str(script), str(SCRIPT.with_name('build-deps.ps1')),
                                 os.sys.executable], cwd=self.root, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('WARNING: Dependency cache miss (windows/liboqs):', result.stdout)
        self.assertIn('PASS cache miss returns Boolean false', result.stdout)
        self.assertEqual(result.stderr, '')

    def stage_rabe(self):
        for name in ['lib/rabe/librabe_ffi.a', 'lib/rabe/librabe_ffi.so',
                     'include/rabe/rabe_ffi.h']:
            self.write('build/deps/linux/' + name)

    def test_cache_hit_preserves_record_timestamp(self):
        self.stage_rabe()
        self.invoke('record')
        path = cache.record_path(self.base, 'rabe')
        before = path.stat().st_mtime_ns
        self.invoke('check')
        self.invoke('record')
        self.assertEqual(before, path.stat().st_mtime_ns)

    def test_changed_input_rejects_cache_and_ready_marker(self):
        self.stage_rabe()
        self.invoke('record')
        ready = self.write('build/deps/linux/lib/.ready')
        with self.assertRaises(SystemExit):
            self.invoke('check', context='input-v2')
        self.assertFalse(ready.exists())

    def test_missing_corrupt_and_added_outputs_reject_cache(self):
        for change in ['missing', 'corrupt', 'added']:
            with self.subTest(change=change):
                self.stage_rabe()
                self.invoke('record')
                library = self.base / 'lib/rabe/librabe_ffi.a'
                if change == 'missing':
                    library.unlink()
                elif change == 'corrupt':
                    library.write_bytes(b'xyz')  # Same size, changed content.
                else:
                    self.write('build/deps/linux/lib/rabe/unexpected.so')
                with self.assertRaises(SystemExit):
                    self.invoke('check')

    def test_incomplete_outputs_cannot_be_recorded_or_marked_ready(self):
        self.write('build/deps/linux/lib/rabe/librabe_ffi.a')
        with self.assertRaises(FileNotFoundError):
            self.invoke('record')
        ready = self.write('build/deps/linux/lib/.ready')
        with self.assertRaises(FileNotFoundError):
            self.invoke('ready', name='all')
        self.assertFalse(ready.exists())

    def test_cryptopp_template_headers_are_required_and_cache_tamper_is_rejected(self):
        self.write('build/deps/linux/lib/cryptopp/libcryptopp.a')
        self.write('build/deps/linux/lib/cryptopp/libcryptopp.so')
        self.write('build/deps/linux/include/cryptopp/aes.h')
        for name in ('aes.h', 'algebra_impl.h', 'eccrypto_impl.h',
                     'eprecomp_impl.h', 'strciphr_impl.h'):
            self.write('vendor/cryptopp/include/' + name)
        headers = [f'build/deps/linux/include/cryptopp/{stem}_impl.h' for stem in
                   ('algebra', 'eccrypto', 'eprecomp', 'strciphr')]
        with self.assertRaises(FileNotFoundError):
            self.invoke('record', name='cryptopp')
        for path in headers:
            self.write(path)
        # A newly added public header missing from the install must also
        # invalidate the cache, even if all four *_impl.h files are present.
        self.write('vendor/cryptopp/include/gcm.h')
        with self.assertRaises(ValueError):
            self.invoke('record', name='cryptopp')
        self.write('build/deps/linux/include/cryptopp/gcm.h')
        self.invoke('record', name='cryptopp')
        self.invoke('check', name='cryptopp')
        # Reject obsolete extra staged headers as well as missing ones.
        extra = self.write('build/deps/linux/include/cryptopp/obsolete.h')
        with self.assertRaises(SystemExit):
            self.invoke('check', name='cryptopp')
        extra.unlink()
        self.invoke('check', name='cryptopp')
        ready = self.write('build/deps/linux/lib/.ready')
        (self.root / headers[2]).unlink()
        with self.assertRaises(SystemExit):
            self.invoke('check', name='cryptopp')
        self.assertFalse(ready.exists())

    def test_cryptopp_recursive_source_inventory_includes_moved_paths(self):
        vendor = self.root / 'vendor/cryptopp'
        sources = [self.write('vendor/cryptopp/include/aes.h'),
                   self.write('vendor/cryptopp/include/algebra_impl.h'),
                   self.write('vendor/cryptopp/src/core/dll.cpp'),
                   self.write('vendor/cryptopp/source-layout.mk')]
        self.assertEqual(cache.SOURCES['cryptopp'], ['vendor/cryptopp'])
        self.assertEqual(set(cache.tree(vendor, source=True)), set(sources))

    def test_pqc_underskrift_ffi_static_shared_header_and_tampering(self):
        archive = self.write('build/deps/linux/lib/pqc-underskrift/libpqc_underskrift_ffi.a')
        self.write('build/deps/linux/lib/pqc-underskrift/libpqc_underskrift_ffi.so')
        self.write('build/deps/linux/include/pqc-underskrift/pqc_underskrift_ffi.h')
        self.invoke('record', name='pqc-underskrift')
        self.invoke('check', name='pqc-underskrift')
        archive.write_bytes(b'modified archive')
        with self.assertRaises(SystemExit):
            self.invoke('check', name='pqc-underskrift')

    def test_ready_requires_all_six_dependencies_and_keeps_timestamp(self):
        libraries = {'cryptopp': 'libcryptopp', 'liboqs': 'liboqs',
                     'rabe': 'librabe_ffi', 'circl': 'libcircl_ffi',
                     'covercrypt': 'libcovercrypt_ffi'}
        headers = {'cryptopp': 'aes.h', 'liboqs': 'oqs/oqs.h', 'rabe': 'rabe_ffi.h',
                   'circl': 'circl_ffi.h', 'covercrypt': 'covercrypt_ffi.h'}
        for name, library in libraries.items():
            for extension in ('a', 'so'):
                self.write(f'build/deps/linux/lib/{name}/{library}.{extension}')
            self.write(f'build/deps/linux/include/{name}/{headers[name]}')
            if name == 'cryptopp':
                self.write('vendor/cryptopp/include/aes.h')
                for stem in ('algebra', 'eccrypto', 'eprecomp', 'strciphr'):
                    self.write(f'build/deps/linux/include/cryptopp/{stem}_impl.h')
                    self.write(f'vendor/cryptopp/include/{stem}_impl.h')
            if name == 'circl':
                self.write('build/deps/linux/include/circl/cpabe_tkn20.h')
            self.invoke('record', name=name)
        self.write('build/deps/linux/lib/pqc-underskrift/libpqc_underskrift_ffi.a')
        self.write('build/deps/linux/lib/pqc-underskrift/libpqc_underskrift_ffi.so')
        self.write('build/deps/linux/include/pqc-underskrift/pqc_underskrift_ffi.h')
        self.invoke('record', name='pqc-underskrift')
        self.invoke('ready', name='all')
        ready = self.base / 'lib/.ready'
        before = ready.stat().st_mtime_ns
        self.invoke('ready', name='all')
        self.assertEqual(before, ready.stat().st_mtime_ns)
        self.assertEqual(len(json.loads(ready.read_text())['dependencies']), 6)
        (self.base / 'lib/circl/libcircl_ffi.so').unlink()
        with self.assertRaises(FileNotFoundError):
            self.invoke('ready', name='all')
        self.assertFalse(ready.exists())

    def test_content_flags_toolchain_and_rename_invalidate_fingerprint(self):
        source = self.write('bindings/ffi/rabe/src/lib.rs')
        self.write('vendor/rabe/src/lib.rs')
        self.write('vendor/upstreams.json')
        for name in ['build-deps.sh', 'build-deps.ps1', 'native-dependency-cache.py',
                     'linux-hardening.py', 'macos-hardening.py',
                     'cryptopp-msvc.props', 'cryptopp-dll.props', 'normalize-msvc-library.ps1']:
            self.write('scripts/' + name)
        identity = ['compiler-v1']
        go_env = json.dumps({'CC': 'cc', 'CXX': 'c++'})

        def fingerprint():
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.invoke('fingerprint')
            return output.getvalue()

        with patch.object(cache, 'tool', side_effect=lambda command: [command, *identity]), \
                patch.object(cache.subprocess, 'check_output', return_value=go_env), \
                patch.dict(os.environ, {'CARGO_HOME': str(self.root / '.cargo')}, clear=True):
            original = fingerprint()
            self.assertEqual(original, fingerprint())
            notice = self.write('bindings/ffi/rabe/THIRD_PARTY_LICENSES.txt', b'generated notices v1')
            self.assertEqual(original, fingerprint())
            notice.write_bytes(b'generated notices v2')
            self.assertEqual(original, fingerprint())
            self.write('vendor/rabe/adhoc.cpp.copied', b'generated marker')
            self.assertEqual(original, fingerprint())
            old_stat = source.stat()
            source.write_bytes(b'xyz')
            os.utime(source, ns=(old_stat.st_atime_ns, old_stat.st_mtime_ns))
            self.assertNotEqual(original, fingerprint())
            source.write_bytes(b'abc')
            self.assertEqual(original, fingerprint())
            macos_probe = self.root / 'scripts/macos-hardening.py'
            macos_probe.write_bytes(b'updated hardening policy')
            self.assertNotEqual(original, fingerprint())
            macos_probe.write_bytes(b'abc')
            self.assertEqual(original, fingerprint())
            with patch.dict(os.environ, {'RUSTFLAGS': '-C opt-level=2'}):
                self.assertNotEqual(original, fingerprint())
            identity[:] = ['compiler-v2']
            self.assertNotEqual(original, fingerprint())
            identity[:] = ['compiler-v1']
            source.rename(source.with_name('renamed.rs'))
            self.assertNotEqual(original, fingerprint())


if __name__ == '__main__':
    unittest.main()
