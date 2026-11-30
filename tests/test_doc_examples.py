import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location('doc_examples', Path(__file__).resolve().parents[1] / 'scripts/check-doc-examples.py')
examples = importlib.util.module_from_spec(spec)
spec.loader.exec_module(examples)


class DocumentationExamples(unittest.TestCase):
    def test_real_docs_share_c_source_and_compiler_commands(self):
        code, _ = examples.extract_examples()
        self.assertIn('int main(void)', code)

    def test_divergent_example_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ('native', 'bindings'):
                (root / 'docs' / name).mkdir(parents=True)
            (root / 'docs/native/api.md').write_text('```c\nint main(void) {}\n```\n-std=c17\n')
            (root / 'docs/bindings/download.md').write_text('```c\nint other(void) {}\n```\n-std=c17\n')
            with self.assertRaisesRegex(ValueError, 'C examples differ'):
                examples.extract_examples(root)

    def test_sdk_archive_cannot_escape_destination(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, 'w') as archive:
            archive.writestr('../escape', 'bad')
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'Unsafe archive'):
                examples.extract_archive(data.getvalue(), Path(directory))

    def test_extracts_packaged_headers_and_library(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, 'w') as archive:
            archive.writestr('sdk/include/api.h', 'header')
            archive.writestr('sdk/lib/library.so', 'library')
        with tempfile.TemporaryDirectory() as directory:
            sdk = examples.extract_archive(data.getvalue(), Path(directory))
            self.assertEqual((sdk / 'include/api.h').read_text(), 'header')

    def test_sdk_archive_symlink_is_rejected(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, 'w') as archive:
            info = zipfile.ZipInfo('sdk/link')
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            archive.writestr(info, '../outside')
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'symlinks'):
                examples.extract_archive(data.getvalue(), Path(directory))

    def test_windows_runtime_prefers_v62_name(self):
        with tempfile.TemporaryDirectory() as directory:
            sdk = Path(directory)
            library = sdk / 'lib'
            library.mkdir()
            (library / 'libcircl_ffi.dll').write_bytes(b'new')
            (library / 'libcpabe_tkn20.dll').write_bytes(b'compat')
            self.assertEqual(examples.windows_runtime_dll(sdk), 'libcircl_ffi.dll')

    def test_windows_runtime_falls_back_to_v61_name(self):
        with tempfile.TemporaryDirectory() as directory:
            sdk = Path(directory)
            library = sdk / 'lib'
            library.mkdir()
            (library / 'libcpabe_tkn20.dll').write_bytes(b'legacy')
            self.assertEqual(examples.windows_runtime_dll(sdk), 'libcpabe_tkn20.dll')
            command = 'Copy-Item "$SDK\\lib\\libcircl_ffi.dll" .'
            adapted = examples.adapt_windows_compilation(command, sdk)
            self.assertIn('libcpabe_tkn20.dll', adapted)
            self.assertNotIn('libcircl_ffi.dll', adapted)

    def test_windows_runtime_requires_known_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            sdk = Path(directory)
            (sdk / 'lib').mkdir()
            with self.assertRaisesRegex(ValueError, 'libcircl_ffi.dll or libcpabe_tkn20.dll'):
                examples.windows_runtime_dll(sdk)


if __name__ == '__main__':
    unittest.main()
