#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stage prebuilt local native runtimes for an editable Python SDK install.

Unlike stage_native.py this never downloads a GitHub Release. It intentionally
replaces previously staged release binaries to avoid loading stale runtimes.
"""
import platform
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEST = Path(__file__).resolve().parent / "pq_cp_abe" / "_libs"

RUNTIMES = {
    "Windows": (
        ROOT / "build/artifacts/windows/libhybrid-pq-cp-abe.dll",
        ROOT / "build/deps/windows/lib/circl/libcircl_ffi.dll",
        ROOT / "build/deps/windows/lib/circl/libcpabe_tkn20.dll",
    ),
    "Linux": (ROOT / "build/artifacts/linux/libhybrid-pq-cp-abe.so",),
    "Darwin": (ROOT / "build/artifacts/macos/libhybrid-pq-cp-abe.dylib",),
}


def main() -> int:
    artifacts = RUNTIMES.get(platform.system())
    if artifacts is None:
        print(f"Unsupported host platform: {platform.system()}", file=sys.stderr)
        return 1

    missing = [path for path in artifacts if not path.is_file() or path.stat().st_size == 0]
    if missing:
        print("Missing or empty native build artifacts:", file=sys.stderr)
        for path in missing:
            print(f"  {path}", file=sys.stderr)
        print("Run 'make' first; python-install never builds native libraries.", file=sys.stderr)
        return 1

    DEST.mkdir(parents=True, exist_ok=True)
    # Drop staged runtimes from other platforms or published releases.
    for old in DEST.iterdir():
        if old.is_file() and old.suffix.lower() in (".so", ".dll", ".dylib"):
            old.unlink()
    for path in artifacts:
        target = DEST / path.name
        shutil.copy2(path, target)
        print(f"Staged local native runtime: {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
