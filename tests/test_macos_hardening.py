# SPDX-License-Identifier: Apache-2.0
"""Portable Mach-O/export-policy regressions; native acceptance runs on macOS."""
import copy
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys
import platform
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('macos_hardening', ROOT / 'scripts/macos-hardening.py')
mac = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mac)


def leb(value):
    result = bytearray()
    while True:
        byte = value & 127
        value >>= 7
        result.append(byte | (128 if value else 0))
        if not value:
            return bytes(result)


def trie(names):
    names = sorted(names)
    offset = 0
    for _ in range(10):
        root = b'\0' + bytes([len(names)]) + b''.join(
            name.encode() + b'\0' + leb(offset + 3*i) for i, name in enumerate(names))
        if len(root) == offset:
            return root + b'\x01\0\0' * len(names)
        offset = len(root)
    raise AssertionError('Fixture trie failed to converge')


def macho(names, *, cli=False, canary=True):
    # Minimal linked-image fixture with real nlist/load-command/trie encodings.
    commands = [struct.pack('<II16sQQQQIIII', 0x19, 72, b'__TEXT', 0, 4096, 0, 0, 5, 5, 0, 0),
                struct.pack('<6I', 0x32, 24, 1, 0x000c0000, 0x000f0000, 0)]
    def dylib(command, name):
        body = name.encode() + b'\0'
        size = (24 + len(body) + 7) & ~7
        return struct.pack('<6I', command, size, 24, 0, 0, 0) + body.ljust(size-24, b'\0')
    commands.append(dylib(12, '/usr/lib/libSystem.B.dylib'))
    if not cli:
        commands.append(dylib(13, '@rpath/libhybrid-pq-cp-abe.dylib'))
    symbols = [(name, 15) for name in names]
    if canary:
        symbols.append(('___stack_chk_fail', 1))
    strings = b'\0'
    records = b''
    for name, kind in symbols:
        records += struct.pack('<IBBHQ', len(strings), kind, 1 if kind == 15 else 0, 0, 0)
        strings += name.encode() + b'\0'
    table = trie(names)
    commands_size = sum(map(len, commands)) + 24 + 16 + 16
    sym_offset = 32 + commands_size
    string_offset = sym_offset + len(records)
    trie_offset = string_offset + len(strings)
    signature_offset = trie_offset + len(table)
    commands += [struct.pack('<6I', 2, 24, sym_offset, len(symbols), string_offset, len(strings)),
                 struct.pack('<4I', 0x80000033, 16, trie_offset, len(table)),
                 struct.pack('<4I', 0x1d, 16, signature_offset, 16)]
    header = struct.pack('<8I', 0xfeedfacf, 0x01000007, 3, 2 if cli else 6,
                         len(commands), commands_size, 0x200000 if cli else 0, 0)
    return header + b''.join(commands) + records + strings + table + b'fixture-signature'


class MacOSHardening(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.headers = self.root / 'include/hybrid_pq_cp_abe'
        self.headers.mkdir(parents=True)
        self.header = self.headers / 'hybrid-pq-cp-abe.h'
        self.header.write_text('LIB_API const char *getVersion(void);\nLIB_API void freeBuffer(void *p);\n')
        (self.headers / 'cpabe-scheme.h').write_text('int ac17_setup(const char *path);\n')
        (self.headers / 'common-utils.h').write_text('inline void secureWipe(void *p, size_t n) {}\n')
        self.public = {'_getVersion', '_freeBuffer', '__Z10ac17_setupPKc', '__Z10secureWipePvm'}

    def test_exact_allowlist_keeps_cpp_and_excludes_runtime_and_prefix_collisions(self):
        symbols = self.public | {'_rust_runtime', '__Z15ac17_setupExtraPKc', '_getVersionInternal'}
        self.assertEqual(set(mac.select_exports(symbols, self.header)), self.public)
        for missing in ('_getVersion', '__Z10ac17_setupPKc'):
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, 'Missing public'):
                mac.select_exports(symbols - {missing}, self.header)
        optional = self.public - {'__Z10secureWipePvm'}
        self.assertEqual(set(mac.select_exports(optional, self.header)), optional)

    def test_reads_actual_load_commands_symbols_and_export_trie(self):
        path = self.root / 'library'
        path.write_bytes(macho(self.public))
        info = mac.read_macho(path)
        self.assertEqual(info['defined'], self.public)
        self.assertEqual(info['exports'], self.public)
        self.assertEqual(info['minimum_os'], (12, 0, 0))
        self.assertTrue(info['signed'])
        self.assertIn('___stack_chk_fail', info['undefined'])
        mac.check_binary(info, 'libhybrid-pq-cp-abe.dylib', 'x86_64', '12.0')

    def test_export_generator_writes_exact_names_without_changing_a_noop_output(self):
        obj = self.root / 'core.o'
        data = bytearray(macho(self.public | {'_internal_runtime'}))
        struct.pack_into('<I', data, 12, 1)
        obj.write_bytes(data)
        output = self.root / 'exports.txt'
        args = ['test', 'exports', '--header', str(self.header), '--output', str(output), '--objects', str(obj)]
        with patch.object(sys, 'argv', args):
            mac.main()
            self.assertEqual(set(output.read_text().splitlines()), self.public)
            timestamp = output.stat().st_mtime_ns
            mac.main()
            self.assertEqual(output.stat().st_mtime_ns, timestamp)
        self.assertFalse(output.with_suffix('.tmp').exists())
        unprotected = bytearray(macho(self.public, canary=False))
        struct.pack_into('<I', unprotected, 12, 1)
        obj.write_bytes(unprotected)
        with patch.object(sys, 'argv', args), self.assertRaisesRegex(ValueError, 'Core objects'):
            mac.main()

    def test_rejects_malformed_binary_and_trie(self):
        path = self.root / 'library'
        path.write_bytes(b'not Mach-O')
        with self.assertRaises(ValueError):
            mac.read_macho(path)
        encoded = bytearray(macho(self.public))
        struct.pack_into('<I', encoded, 36, 0xffffffff)
        path.write_bytes(encoded)
        with self.assertRaises(ValueError):
            mac.read_macho(path)
        with self.assertRaises(ValueError):
            mac.uleb(b'\x80' * 11, 0)
        with self.assertRaises(ValueError):
            mac.export_trie(b'\0\x01a\0\0')

    def test_binary_policy_rejects_missing_mitigations_and_local_paths(self):
        path = self.root / 'cli'
        path.write_bytes(macho(self.public, cli=True))
        good = mac.read_macho(path)
        mac.check_binary(good, 'pq-cp-abe', 'x86_64', '12.0')
        changes = [dict(cpu=0x0100000c), dict(minimum_os=(13, 0, 0)), dict(flags=0),
                   dict(flags=good['flags'] | 0x20000), dict(segments=[('__DATA', 7)]),
                   dict(undefined=set()), dict(signed=False),
                   dict(dependencies=['/Users/builder/dependency.dylib']),
                   dict(rpaths=['/opt/homebrew/lib'])]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                mac.check_binary(dict(good, **change), 'pq-cp-abe', 'x86_64', '12.0')

    def package(self, extra=()):
        package = self.root / 'sdk'
        (package / 'bin').mkdir(parents=True)
        (package / 'lib').mkdir()
        (package / 'bin/pq-cp-abe').write_bytes(macho(self.public, cli=True))
        (package / 'lib/libhybrid-pq-cp-abe.dylib').write_bytes(macho(self.public | set(extra)))
        exports = self.root / 'exports.txt'
        exports.write_text('\n'.join(sorted(self.public)) + '\n')
        return package, exports

    def test_verifier_checks_final_signatures_and_links_all_cpp_adapters(self):
        package, exports = self.package()
        with patch.object(mac.subprocess, 'run') as run:
            result = mac.verify_package(package, exports, 'x86_64', '12.0', self.header)
        self.assertEqual(result['status'], 'passed')
        self.assertEqual(result['public_export_count'], 4)
        calls = [call.args[0] for call in run.call_args_list]
        self.assertEqual(calls[0][:4], ['codesign', '--verify', '--strict', '--verbose=2'])
        self.assertEqual(calls[1][:4], ['codesign', '--verify', '--strict', '--verbose=2'])
        self.assertEqual(calls[2][0], 'clang++')
        self.assertIn('-lhybrid-pq-cp-abe', calls[2])
        self.assertEqual(len(calls), 4)

    def test_extra_exports_or_broken_signature_block_acceptance(self):
        package, exports = self.package(extra=['_private_runtime'])
        with patch.object(mac.subprocess, 'run'), self.assertRaisesRegex(ValueError, 'Export mismatch'):
            mac.verify_package(package, exports, 'x86_64', '12.0', self.header)
        (package / 'lib/libhybrid-pq-cp-abe.dylib').write_bytes(macho(self.public))
        with patch.object(mac.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'codesign')), \
                self.assertRaises(subprocess.CalledProcessError):
            mac.verify_package(package, exports, 'x86_64', '12.0', self.header)

    def test_stack_probe_requires_real_instrumentation_in_object(self):
        def compile(args, **kwargs):
            self.assertIn('-fstack-protector-strong', args)
            Path(args[-1]).write_bytes(macho(set()))
        with patch.object(mac.subprocess, 'run', side_effect=compile):
            self.assertEqual(mac.probe('clang++', 'c++'), ['-fstack-protector-strong'])
        def unprotected(args, **kwargs):
            Path(args[-1]).write_bytes(macho(set(), canary=False))
        with patch.object(mac.subprocess, 'run', side_effect=unprotected), self.assertRaises(ValueError):
            mac.probe('clang++', 'c++')

    def test_archive_paths_cannot_escape_temporary_directory(self):
        archive = self.root / 'unsafe.zip'
        with zipfile.ZipFile(archive, 'w') as zipped:
            zipped.writestr('../escape', 'bad')
        with self.assertRaisesRegex(ValueError, 'Unsafe SDK'):
            mac.verify_archive(archive)

    @unittest.skipUnless(sys.platform == 'darwin', 'Native Mach-O linking/codesign requires macOS')
    def test_native_linker_preserves_cpp_hides_internal_and_checks_signatures(self):
        package, _ = self.package()
        source = self.root / 'core.cpp'
        source.write_text('''
            static __attribute__((noinline)) int stack_work(int n) {
                volatile char bytes[32] = {};
                bytes[n & 31] = static_cast<char>(n);
                return bytes[(n + 1) & 31];
            }
            extern "C" const char *getVersion() { stack_work(1); return "fixture"; }
            extern "C" void freeBuffer(void *) {}
            int ac17_setup(const char *) { return stack_work(2); }
            extern "C" int private_runtime() { return 7; }
        ''')
        obj = self.root / 'core.o'
        flags = ['-O2', '-fstack-protector-strong', '-mmacosx-version-min=12.0']
        subprocess.run(['clang++', *flags, '-c', str(source), '-o', str(obj)], check=True)
        exports = self.root / 'native-exports.txt'
        exports.write_text('\n'.join(mac.select_exports(mac.read_macho(obj)['defined'], self.header)) + '\n')
        library = package / 'lib/libhybrid-pq-cp-abe.dylib'
        subprocess.run(['clang++', '-dynamiclib', '-mmacosx-version-min=12.0', str(obj),
                        '-Wl,-install_name,@rpath/libhybrid-pq-cp-abe.dylib',
                        '-Wl,-exported_symbols_list,' + str(exports), '-o', str(library)], check=True)
        cli_source = self.root / 'cli.cpp'
        cli_source.write_text(source.read_text() + '\nint main() { return stack_work(3); }\n')
        cli = package / 'bin/pq-cp-abe'
        subprocess.run(['clang++', *flags, str(cli_source), '-Wl,-pie', '-o', str(cli)], check=True)
        for binary in (cli, library):
            subprocess.run(['codesign', '--force', '--sign', '-', str(binary)], check=True)
        result = mac.verify_package(package, exports, platform.machine(), '12.0', self.header)
        self.assertEqual(result['status'], 'passed')
        self.assertNotIn('_private_runtime', mac.read_macho(library)['exports'])
        # Changing signed bytes must fail verification, never be silently re-signed.
        content = bytearray(library.read_bytes())
        index = content.index(b'fixture')
        content[index] ^= 1
        library.write_bytes(content)
        with self.assertRaises(subprocess.CalledProcessError):
            mac.verify_package(package, exports, platform.machine(), '12.0', self.header)


if __name__ == '__main__':
    unittest.main()
