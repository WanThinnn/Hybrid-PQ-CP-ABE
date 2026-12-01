#!/usr/bin/env python3
"""Mark Rust psm's Linux assembly object as requiring a non-executable stack.

The upstream psm build produces an x86_64 assembly object without the
.note.GNU-stack ELF section. When embedded in the SDK static archive, GNU ld
otherwise gives consumer executables an executable stack by default.
This only adjusts the ELF metadata of that specific object (not its code).
"""

import argparse
from pathlib import Path
import subprocess
import tempfile


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def archive_members(archive):
    return subprocess.check_output(["ar", "t", str(archive)], text=True).splitlines()


def sections(obj):
    return subprocess.check_output(["readelf", "-SW", str(obj)], text=True)


def fix_archive(archive):
    members = archive_members(archive)
    candidates = [name for name in members if name.endswith("-x86_64.o")]
    if not candidates:
        # Other targets do not necessarily use psm's x86_64 assembly.
        print(f"GNU-stack: no x86_64 assembler member in {archive}")
        return

    with tempfile.TemporaryDirectory(prefix="hcpabe-gnu-stack-") as tmp:
        temp = Path(tmp)
        for name in candidates:
            obj = temp / name
            with obj.open("wb") as dst:
                run("ar", "p", str(archive), name, stdout=dst)
            symbols = subprocess.check_output(["nm", "-g", str(obj)], text=True)
            if "rust_psm_stack_pointer" not in symbols:
                continue
            if ".note.GNU-stack" in sections(obj):
                print(f"GNU-stack: already present in {name}")
                return
            # The empty section declares that this object does not need
            # executable stack; do not change its executable .text section.
            note = temp / "empty-note"
            note.touch()
            patched = temp / "patched" / name
            patched.parent.mkdir()
            run("objcopy", "--add-section", f".note.GNU-stack={note}",
                "--set-section-flags", ".note.GNU-stack=readonly",
                str(obj), str(patched))
            if ".note.GNU-stack" not in sections(patched):
                raise RuntimeError(f"objcopy did not add GNU-stack note to {name}")
            # gcc-ar uses the same GCC plugin as the SDK's merged-archive step.
            run("gcc-ar", "r", str(archive), str(patched))
            run("gcc-ranlib", str(archive))
            print(f"GNU-stack: patched {name} in {archive}")
            return
    raise RuntimeError("Found x86_64 assembly but not the expected rust-psm object")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    if not args.archive.is_file():
        parser.error(f"archive not found: {args.archive}")
    fix_archive(args.archive)


if __name__ == "__main__":
    main()
