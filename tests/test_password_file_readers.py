# SPDX-License-Identifier: Apache-2.0
"""Exercise the actual Python CLI reader without loading native crypto binaries."""
import ast
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "bindings/python/pq_cp_abe/cli/key_formats.py"
tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
reader = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_read_password_file")
namespace = {"Path": Path}
exec(compile(ast.Module(body=[reader], type_ignores=[]), str(SOURCE), "exec"), namespace)
read_password = namespace["_read_password_file"]


class PasswordFileTests(unittest.TestCase):
    def test_first_line_and_whitespace(self):
        cases = [
            (b"", b""), (b"\nignored", b""), (b"\r\nignored", b""),
            (b"secret", b"secret"), (b"secret\n", b"secret"),
            (b"secret\r\n", b"secret"), (b"secret\nignored", b"secret"),
            (b"secret\r\n" + b"x" * 10000, b"secret"),
            (b"  secret \t\r\nignored", b"  secret \t"),
            (b"secret\r", b"secret\r"), (b"sec\rret\n", b"sec\rret"),
            (b"a" * 1024, b"a" * 1024),
            (b"a" * 1024 + b"\nignored", b"a" * 1024),
            (b"a" * 1024 + b"\r\nignored", b"a" * 1024),
        ]
        with TemporaryDirectory() as directory:
            path = Path(directory) / "password.txt"
            for content, expected in cases:
                with self.subTest(size=len(content), prefix=content[:20]):
                    path.write_bytes(content)
                    self.assertEqual(read_password(path), expected)

    def test_overlong_first_line_is_rejected(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "password.txt"
            for ending in (b"", b"\n", b"\r\n"):
                path.write_bytes(b"a" * 1025 + ending)
                with self.assertRaisesRegex(ValueError, "1024"):
                    read_password(path)


if __name__ == "__main__":
    unittest.main()
