# SPDX-License-Identifier: Apache-2.0
"""Exercise actual Crypto++ source archives and fail-closed layout validation."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/check-cryptopp-layout.py'
VENDOR = ROOT / 'vendor/cryptopp'
spec = importlib.util.spec_from_file_location('cryptopp_layout', SCRIPT)
layout = importlib.util.module_from_spec(spec)
spec.loader.exec_module(layout)


class CryptoPPSourcePackageTests(unittest.TestCase):
    def fixture(self, root):
        groups = {'ALL_CPP': ['src/core/cryptlib.cpp', layout.REGENERABLE],
                  'HEADERS': ['include/cryptlib.h'], 'ARM_ASM': [],
                  'MASM': ['src/core/cpuid64.asm']}
        entries = set(sum(groups.values(), [])) - {layout.REGENERABLE}
        entries |= {layout.PROTOTYPE, 'source-layout.mk', 'License.txt', 'GNUmakefile',
                    'GNUmakefile-cross', 'cryptopp.rc'}
        entries |= {name + suffix for name in layout.PROJECTS
                    for suffix in ('.vcxproj', '.vcxproj.filters')}
        for name in entries:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('synthetic source', encoding='utf-8')
        (root / 'Filelist.txt').write_text('\n'.join(sorted(entries)) + '\n', encoding='utf-8')
        return groups

    def test_current_source_layout_passes(self):
        result = layout.verify(VENDOR)
        self.assertEqual((result['cpp'], result['headers'], result['assembly']), (203, 196, 9))

    def test_real_extracted_source_archive_has_all_windows_inputs_without_local_settings(self):
        groups = layout.manifest(VENDOR)
        entries = layout.filelist(VENDOR, groups)
        with tempfile.TemporaryDirectory(prefix='cryptopp-source-archive-') as directory:
            root = Path(directory)
            archive = root / 'source.zip'
            with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as bundle:
                for name in entries:
                    bundle.write(VENDOR / name, name)
            extracted = root / 'extracted'
            with zipfile.ZipFile(archive) as bundle:
                bundle.extractall(extracted)
            self.assertTrue((extracted / 'src/core/cpuid64.asm').is_file())
            self.assertTrue((extracted / 'source-layout.mk').is_file())
            self.assertFalse((extracted / 'cryptest.vcxproj.user').exists())
            self.assertFalse((extracted / layout.REGENERABLE).exists())
            self.assertTrue((extracted / layout.PROTOTYPE).is_file())
            # Neither Git nor ignored planning CSV/JSON is available in this
            # extracted tree; this is the public source package contract.
            result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--source', str(extracted)],
                                    cwd=extracted, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('assembly=9', result.stdout)
            self.assertFalse((extracted / layout.REGENERABLE).exists())
            for name in layout.IMPL:
                header = extracted / 'include' / f'{name}_impl.h'
                header.write_bytes(header.read_bytes().replace(b'\r\n', b'\n').replace(b'\n', b'\r\n'))
            result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--source', str(extracted)],
                                    cwd=extracted, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_omitted_required_masm_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            groups = self.fixture(root)
            path = root / 'Filelist.txt'
            path.write_text(path.read_text().replace('src/core/cpuid64.asm\n', ''), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Required sources absent.*cpuid64'):
                layout.filelist(root, groups)

    def test_local_ide_settings_are_rejected_even_when_the_file_exists(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            groups = self.fixture(root)
            (root / 'cryptest.vcxproj.user').write_text('synthetic local settings')
            with (root / 'Filelist.txt').open('a') as stream:
                stream.write('cryptest.vcxproj.user\n')
            with self.assertRaisesRegex(ValueError, 'Local settings/build output'):
                layout.filelist(root, groups)

    def test_missing_manifest_and_unsafe_archive_paths_are_rejected(self):
        for name in ('source-layout.mk', '../outside.h'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                groups = self.fixture(root)
                if name == 'source-layout.mk':
                    (root / name).unlink()
                else:
                    with (root / 'Filelist.txt').open('a') as stream:
                        stream.write(name + '\n')
                with self.assertRaises(ValueError):
                    layout.filelist(root, groups)

    def test_duplicate_manifest_entries_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            text = (VENDOR / 'source-layout.mk').read_text()
            text = text.replace('src/symmetric/3way.cpp', 'src/symmetric/3way.cpp src/symmetric/3way.cpp', 1)
            (root / 'source-layout.mk').write_text(text)
            with self.assertRaisesRegex(ValueError, 'duplicate manifest group'):
                layout.manifest(root)

    def test_changed_template_body_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'include').mkdir()
            data = (VENDOR / 'include/algebra_impl.h').read_bytes()
            data = data.replace(b'// algebra.cpp', b'// altered.cpp', 1)
            self.assertNotEqual(data, (VENDOR / 'include/algebra_impl.h').read_bytes())
            (root / 'include/algebra_impl.h').write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'Pinned implementation body changed'):
                layout.templates_and_includes(root)


if __name__ == '__main__':
    unittest.main()
