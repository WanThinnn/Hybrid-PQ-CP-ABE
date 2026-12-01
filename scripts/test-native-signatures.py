#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run 6.2 acceptance against existing artifacts; never build or clean anything."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", required=True, choices=("windows", "linux", "macos"))
    args = parser.parse_args()
    suffix = {"windows": ".dll", "linux": ".so", "macos": ".dylib"}[args.platform]
    artifacts = ROOT / "build/artifacts" / args.platform
    library = artifacts / ("libhybrid-pq-cp-abe" + suffix)
    cli = artifacts / ("pq-cp-abe.exe" if args.platform == "windows" else "pq-cp-abe")
    for path in (library, cli):
        if not path.is_file():
            parser.error(f"Missing prebuilt artifact: {path}")
    env = os.environ.copy()
    env["HCPABE_NATIVE_LIBRARY"] = str(library)
    env["PYTHONPATH"] = str(ROOT / "bindings/python")
    for script in ("test_composite_signature.py", "test_user_profile.py", "test_pdf_signature_native.py"):
        subprocess.run([sys.executable, str(ROOT / "tests" / script), str(library)],
                       cwd=ROOT, env=env, check=True)
    for pattern in ("test_public_exports.py", "test_pdf_signatures.py", "test_user_profile.py", "test_document_facade.py", "test_offline_pki.py"):
        subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "bindings/python/tests",
                        "-p", pattern, "-v"], cwd=ROOT, env=env, check=True)
    subprocess.run([sys.executable, str(ROOT / "tests/test_signature_cli_native.py"), str(cli)],
                   cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    main()
