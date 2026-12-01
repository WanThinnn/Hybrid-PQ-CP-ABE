#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the interpreter and offline editable-install build prerequisites."""
import importlib.metadata
import sys

required = {"pip": None, "setuptools": (77,), "wheel": None}


def main():
    missing = []
    if sys.version_info < (3, 10):
        missing.append("Python >= 3.10")
    print(f"[INFO] Python: {sys.executable} ({sys.version.split()[0]})")
    for name, minimum in required.items():
        try:
            version = importlib.metadata.version(name)
            parts = []
            for part in version.split("."):
                digits = ""
                for character in part:
                    if not character.isdigit():
                        break
                    digits += character
                if not digits:
                    break
                parts.append(int(digits))
            if minimum and tuple(parts[:len(minimum)]) < minimum:
                missing.append(f"{name} >= {'.'.join(map(str, minimum))} (found {version})")
            else:
                print(f"[OK] {name}: {version}")
        except importlib.metadata.PackageNotFoundError:
            missing.append(name)
    for item in missing:
        print(f"[MISSING] {item}", file=sys.stderr)
    if missing:
        print("Install Python packaging tools into the selected interpreter/venv before 'make python-install'.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
