"""P5 Crypto++ staging contract tests; no dependency/library build is performed."""
import hashlib
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
VENDOR_HEADERS = ROOT / "vendor/cryptopp/include"
IMPL = ("algebra_impl.h", "eccrypto_impl.h", "eprecomp_impl.h", "strciphr_impl.h")
# Windows must opt into a specific MSYS2/Git Bash rather than picking WSL.
BASH = os.environ.get("HCPABE_TEST_BASH") or (shutil.which("bash") if os.name != "nt" else None)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def header_copy_recipe(filename, fragment):
    source = (ROOT / "scripts" / filename).read_text(encoding="utf-8")
    lines = [line.strip() for line in source.splitlines()
             if line.strip().startswith("cp ") and fragment in line]
    if len(lines) != 1:
        raise AssertionError(f"Expected one staging recipe in {filename}: {fragment}, found {lines}")
    return lines[0]


class CryptoPPStagingTests(unittest.TestCase):
    def test_msvc_adhoc_generator_uses_relocated_source_and_intermediate_marker(self):
        ns = {"m": "http://schemas.microsoft.com/developer/msbuild/2003"}
        project = ET.parse(ROOT / "vendor/cryptopp/cryptlib.vcxproj")
        item = project.find(".//m:CustomBuild[@Include='src\\test\\adhoc.cpp.proto']", ns)
        self.assertIsNotNone(item)
        command = item.findtext("m:Command", "", ns)
        self.assertIn('if not exist "$(ProjectDir)src\\test\\adhoc.cpp"', command)
        self.assertIn('copy "%(FullPath)" "$(ProjectDir)src\\test\\adhoc.cpp"', command)
        self.assertIn('echo: >> "$(IntDir)adhoc.cpp.copied"', command)
        self.assertEqual(item.findtext("m:Outputs", "", ns), '$(IntDir)adhoc.cpp.copied;%(Outputs)')

    def test_header_verifier_rejects_missing_extra_and_corrupt_outputs(self):
        with tempfile.TemporaryDirectory(prefix="cryptopp-header-check-") as directory:
            source = Path(directory) / "source"
            installed = Path(directory) / "installed"
            source.mkdir()
            installed.mkdir()

            def check(expected_code):
                result = subprocess.run(
                    [sys.executable, str(ROOT / "scripts/check-cryptopp-headers.py"),
                     str(source), str(installed)], capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, expected_code, result.stdout + result.stderr)
                return result.stdout + result.stderr

            self.assertIn("source_count=0", check(1))
            (source / "aes.h").write_bytes(b"synthetic AES header")
            self.assertIn("missing=['aes.h']", check(1))
            shutil.copyfile(source / "aes.h", installed / "aes.h")
            check(0)
            (installed / "obsolete.h").write_bytes(b"obsolete")
            self.assertIn("extra=['obsolete.h']", check(1))
            (installed / "obsolete.h").unlink()
            (installed / "aes.h").write_bytes(b"corrupt header")
            self.assertIn("contents differ", check(1))
            shutil.copyfile(source / "aes.h", installed / "aes.h")
            check(0)

    def test_source_and_consumer_layout_contract(self):
        self.assertTrue((VENDOR_HEADERS / "aes.h").is_file())
        self.assertTrue(all((VENDOR_HEADERS / name).is_file() for name in IMPL))
        self.assertFalse((ROOT / "vendor/cryptopp/include/cryptopp").exists())
        native = (ROOT / "scripts/build-deps.sh").read_text(encoding="utf-8")
        wasm = (ROOT / "scripts/build-wasm-deps.sh").read_text(encoding="utf-8")
        windows = (ROOT / "scripts/build-deps.ps1").read_text(encoding="utf-8")
        cache = (ROOT / "scripts/native-dependency-cache.py").read_text(encoding="utf-8")
        self.assertIn('cp "$work/include/"*.h "$INCLUDE_DIR/cryptopp/"', native)
        self.assertIn('cp "$WORK/cryptopp/include/"*.h "$DEPS/include/cryptopp/"', wasm)
        self.assertIn(r'Get-ChildItem "vendor\cryptopp\include" -Filter "*.h" -File', windows)
        self.assertIn(r'vendor\cryptopp\src\test\fipstest.cpp', windows)
        self.assertIn(r'vendor\cryptopp\src\core\dll.cpp', windows)
        self.assertIn("stem}_impl.h", cache)
        self.assertEqual(wasm.count('python3 scripts/check-cryptopp-headers.py vendor/cryptopp/include'), 2)
        self.assertIn('wasm-hardening.py,check-cryptopp-headers.py}', wasm)
        for name in IMPL:
            self.assertIn("include/cryptopp/" + name, wasm)

    def test_portable_clean_and_warm_staging_preserves_all_headers(self):
        # On Windows this exercises the same flat-header inventory without
        # accidentally picking WSL's bash.exe instead of MSYS2 Bash.
        vendor_names = {p.name for p in VENDOR_HEADERS.glob("*.h")}
        with tempfile.TemporaryDirectory(prefix="cryptopp-p5-portable-") as root:
            dest = Path(root) / "include/cryptopp"
            dest.mkdir(parents=True)
            for warm_run in (False, True):
                for header in VENDOR_HEADERS.glob("*.h"):
                    shutil.copyfile(header, dest / header.name)
                self.assertEqual({p.name for p in dest.glob("*.h")}, vendor_names)
                for name in vendor_names:
                    self.assertEqual(digest(VENDOR_HEADERS / name), digest(dest / name))

    @unittest.skipUnless(BASH,
                         "Bash required; Windows can select MSYS2 Bash with HCPABE_TEST_BASH")
    def test_native_and_wasm_stage_real_headers_in_isolated_tree(self):
        vendor_names = {path.name for path in VENDOR_HEADERS.glob("*.h")}
        self.assertTrue(set(IMPL).issubset(vendor_names))
        self.assertIn("aes.h", vendor_names)
        with tempfile.TemporaryDirectory(prefix="cryptopp-p5-isolated-") as directory:
            tmp = Path(directory)
            work = tmp / ".work"
            source_root = work / "cryptopp"
            shutil.copytree(VENDOR_HEADERS, source_root / "include")
            (source_root / "root-only.h").write_text("must not install", encoding="utf-8")
            # The vendor include directory contains only flat header files.
            # Set case-sensitive work/WORK inside Bash: Windows environment
            # variables cannot carry both names independently.
            variables = {
                "work": source_root,
                "WORK": work,
                "INCLUDE_DIR": tmp / "native" / "include",
                "DEPS": tmp / "wasm",
            }
            assignments = "\n".join(f"{key}={shlex.quote(value.as_posix())}"
                                    for key, value in variables.items())
            cases = (
                ("build-deps.sh", '"$work/include/"*.h', tmp / "native/include/cryptopp"),
                ("build-wasm-deps.sh", '"$WORK/cryptopp/include/"*.h', tmp / "wasm/include/cryptopp"),
            )
            for script, fragment, dest in cases:
                with self.subTest(script=script):
                    dest.mkdir(parents=True)
                    command = header_copy_recipe(script, fragment)
                    # Execute ONLY the extracted cp header recipe with synthetic
                    # paths. This does not invoke Make, compilers or SDK scripts.
                    for warm_run in (False, True):
                        result = subprocess.run(
                            [BASH, "-c", assignments + "\n" + command], cwd=tmp,
                            capture_output=True, text=True, timeout=30,
                        )
                        self.assertEqual(result.returncode, 0,
                                         f"{script}: {result.stdout} {result.stderr}")
                        installed = {p.name for p in dest.glob("*.h") if p.is_file()}
                        self.assertEqual(installed, vendor_names)
                        self.assertFalse((dest / "root-only.h").exists())
                        for name in vendor_names:
                            self.assertEqual(digest(VENDOR_HEADERS / name), digest(dest / name))
                    print(f"PASS {script}: {len(vendor_names)} flat headers copied on clean and warm staging")


if __name__ == "__main__":
    unittest.main()
