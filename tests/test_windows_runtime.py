"""Check that Windows consumers do not need the private build directory."""
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(platform.system() == "Windows", "Windows runtime layout")
class WindowsRuntimeTests(unittest.TestCase):
    def test_runtime_is_published_for_library_and_cli_consumers(self):
        for relative in (
            "lib/libhybrid-pq-cp-abe.dll", "lib/libcircl_ffi.dll",
            "build/artifacts/windows/pq-cp-abe.exe",
            "build/artifacts/windows/libcircl_ffi.dll",
        ):
            with self.subTest(path=relative):
                self.assertTrue((ROOT / relative).is_file(), f"Missing runtime output: {relative}")

    def test_install_places_circl_runtime_in_bin_and_lib(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = root / "artifacts"
            headers = root / "headers" / "hybrid_pq_cp_abe"
            artifacts.mkdir()
            headers.mkdir(parents=True)
            (headers / "api.h").write_text("/* test header */\n")
            files = {
                "pq-cp-abe.exe": b"cli",
                "libcircl_ffi.dll": b"circl-runtime",
                "libcircl_ffi.lib": b"circl-import",
                "libhybrid-pq-cp-abe.lib": b"static-lib",
                "libhybrid-pq-cp-abe.dll": b"shared-lib",
                "libhybrid-pq-cp-abe_dll.lib": b"shared-import",
            }
            for name, data in files.items():
                (artifacts / name).write_bytes(data)
            prefix = root / "installed"
            command = [
                "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-File", str(ROOT / "scripts" / "install-cli.ps1"),
                "-Executable", str(artifacts / "pq-cp-abe.exe"),
                "-Runtime", str(artifacts / "libcircl_ffi.dll"),
                "-IncludeDirectory", str(headers.parent),
                "-StaticLibrary", str(artifacts / "libhybrid-pq-cp-abe.lib"),
                "-SharedLibrary", str(artifacts / "libhybrid-pq-cp-abe.dll"),
                "-SharedImportLibrary", str(artifacts / "libhybrid-pq-cp-abe_dll.lib"),
                "-RuntimeImportLibrary", str(artifacts / "libcircl_ffi.lib"),
                "-Prefix", str(prefix), "-SkipPathUpdate",
            ]
            result = subprocess.run(command, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for subdir in ("bin", "lib"):
                with self.subTest(subdir=subdir):
                    self.assertEqual((prefix / subdir / "libcircl_ffi.dll").read_bytes(),
                                     files["libcircl_ffi.dll"])
            self.assertEqual((prefix / "lib" / "libcircl_ffi.lib").read_bytes(),
                             files["libcircl_ffi.lib"])

    def test_public_dll_loads_with_only_its_published_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            for name in ("libhybrid-pq-cp-abe.dll", "libcircl_ffi.dll"):
                shutil.copy2(ROOT / "lib" / name, output / name)
            worker = """
import ctypes, os, sys
with os.add_dll_directory(os.getcwd()):
    library = ctypes.CDLL(os.path.abspath('libhybrid-pq-cp-abe.dll'), winmode=0x1100)
    library.getVersion.restype = ctypes.c_char_p
    assert library.getVersion()
    print(library.getVersion().decode())
"""
            result = subprocess.run([sys.executable, "-c", worker], cwd=output,
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
