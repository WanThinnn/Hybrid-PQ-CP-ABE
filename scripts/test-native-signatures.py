#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run 6.2 acceptance against existing artifacts; never build or clean anything."""
import argparse
import ctypes
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", required=True, choices=("windows", "linux", "macos"))
    parser.add_argument("--version-file", type=Path)
    args = parser.parse_args()
    suffix = {"windows": ".dll", "linux": ".so", "macos": ".dylib"}[args.platform]
    artifacts = ROOT / "build/artifacts" / args.platform
    library = artifacts / ("libhybrid-pq-cp-abe" + suffix)
    cli = artifacts / ("pq-cp-abe.exe" if args.platform == "windows" else "pq-cp-abe")
    for path in (library, cli):
        if not path.is_file():
            parser.error(f"Missing prebuilt artifact: {path}")
    env = os.environ.copy()
    if args.version_file is not None:
        version_arg = str(args.version_file)
        if os.name == "nt" and len(version_arg) >= 3 and version_arg[0] == "/" and version_arg[2] == "/":
            version_arg = f"{version_arg[1].upper()}:{version_arg[2:]}"
        version_path = Path(version_arg)
        version_file = version_path if version_path.is_absolute() else (ROOT / version_path)
        if not version_file.is_file():
            parser.error(f"Missing version file: {version_file}")
    else:
        dll_directory = os.add_dll_directory(str(artifacts)) if os.name == "nt" and hasattr(os, "add_dll_directory") else None
        try:
            native = ctypes.CDLL(str(library))
            native.getVersion.restype = ctypes.c_char_p
            native_version = native.getVersion().decode()
        finally:
            if dll_directory:
                dll_directory.close()
        matches = [
            candidate for candidate in (ROOT / "VERSION", ROOT / "VERSION-DEV")
            if candidate.is_file() and candidate.read_text(encoding="utf-8").strip() == native_version
        ]
        if len(matches) != 1:
            parser.error(
                f"Native artifact version {native_version!r} does not uniquely match VERSION or VERSION-DEV"
            )
        version_file = matches[0]
    env["VERSION_FILE"] = str(version_file.resolve())
    env["HCPABE_NATIVE_LIBRARY"] = str(library)
    env["PYTHONPATH"] = str(ROOT / "bindings/python")
    for script in ("test_composite_signature.py", "test_user_profile.py", "test_pdf_signature_native.py"):
        subprocess.run([sys.executable, str(ROOT / "tests" / script), str(library)],
                       cwd=ROOT, env=env, check=True)
    for pattern in ("test_public_exports.py", "test_modern_api.py", "test_oop.py", "test_cli_61.py",
                    "test_pdf_signatures.py", "test_user_profile.py", "test_document_facade.py", "test_offline_pki.py"):
        subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "bindings/python/tests",
                        "-p", pattern, "-v"], cwd=ROOT, env=env, check=True)
    subprocess.run([sys.executable, str(ROOT / "tests/test_signature_cli_native.py"), str(cli)],
                   cwd=ROOT, env=env, check=True)
    subprocess.run([sys.executable, str(ROOT / "tests/signature_acceptance.py")],
                   cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    main()
