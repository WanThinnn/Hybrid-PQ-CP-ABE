#!/usr/bin/env python3
"""P2 path and template-implementation compatibility for vendored Crypto++.

--apply intentionally rewires only include paths and four template implementation
units, preserving their original bodies inside installable flat *_impl.h headers.
--verify checks source body hashes and the required P2 relationships; it neither
builds the SDK nor claims platform validation. The CSV baseline from P0 is required.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor/cryptopp"
PLAN = ROOT / "docs/plan/cryptopp-migrate"
MAP = PLAN / "source-map.csv"
EVIDENCE = PLAN / "p2-include-audit.json"
UNITS = {
    "algebra": "core",
    "eccrypto": "pubkey",
    "eprecomp": "pubkey",
    "strciphr": "core",
}
HEADER_INCLUDES = {
    "algebra.h": ('#include "algebra.cpp"', '#include "algebra_impl.h"'),
    "eccrypto.h": ('#include "eccrypto.cpp"', '#include "eccrypto_impl.h"'),
    "eprecomp.h": ('#include "eprecomp.cpp"', '#include "eprecomp_impl.h"'),
    "strciphr.h": ('# include "strciphr.cpp"', '# include "strciphr_impl.h"'),
}
CROSS_INCLUDES = {
    "src/pubkey/ec2n.cpp": {
        '#include "algebra.cpp"': '#include "algebra_impl.h"',
        '#include "eprecomp.cpp"': '#include "eprecomp_impl.h"',
    },
    "src/pubkey/ecp.cpp": {
        '#include "algebra.cpp"': '#include "algebra_impl.h"',
    },
    "src/pubkey/xtr.cpp": {
        '#include "algebra.cpp"': '#include "algebra_impl.h"',
    },
    "src/util/ida.cpp": {
        '#include "polynomi.cpp"': '#include "../core/polynomi.cpp"',
    },
}
MSVC = [
    "cryptlib.vcxproj", "cryptdll.vcxproj", "cryptest.vcxproj",
    "dlltest.vcxproj",
]
GUARD_START = "#ifndef CRYPTOPP_{name}_IMPL_H\n#define CRYPTOPP_{name}_IMPL_H\n".encode
GUARD_END = b"\n#endif // CRYPTOPP_{name}_IMPL_H\n"
COMMENT = b"// Crypto++ template-implementation unit; the body below is unchanged from 8.9.0.\n"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def maps():
    with MAP.open(encoding="utf-8", newline="") as handle:
        return {Path(r["new_path"]).name: r for r in csv.DictReader(handle)}


def impl_bytes(filename, data):
    stem = filename.removesuffix("_impl.h").upper()
    start = f"#ifndef CRYPTOPP_{stem}_IMPL_H\n#define CRYPTOPP_{stem}_IMPL_H\n".encode()
    end = f"\n#endif // CRYPTOPP_{stem}_IMPL_H\n".encode()
    pre = start + COMMENT
    if not data.startswith(pre) or not data.endswith(end):
        raise ValueError(f"Invalid wrapper content in {filename}")
    return data[len(pre):-len(end)]


def exact_replace(path: Path, old: bytes, new: bytes) -> None:
    data = path.read_bytes()
    n = data.count(old)
    if n != 1:
        raise ValueError(f"{path}: expected one match of {old!r}, got {n}")
    path.write_bytes(data.replace(old, new, 1))


def apply():
    legacy = maps()
    # Preflight: ensure source bytes still match the P0/P1 verified version.
    for name, group in UNITS.items():
        source = VENDOR / "src" / group / f"{name}.cpp"
        header = VENDOR / "include" / f"{name}_impl.h"
        if header.exists():
            raise ValueError(f"Refusing to overwrite existing {header}")
        if sha(source.read_bytes()) != legacy[f"{name}.cpp"]["sha256"]:
            raise ValueError(f"Source changed since P0; review manually: {source}")
    # Preserve actual implementation bytes. The new .cpp is only a wrapper
    # compiled as before; the private header is also installed with flat *.h.
    for name, group in UNITS.items():
        source = VENDOR / "src" / group / f"{name}.cpp"
        data = source.read_bytes()
        start = f"#ifndef CRYPTOPP_{name.upper()}_IMPL_H\n#define CRYPTOPP_{name.upper()}_IMPL_H\n".encode()
        end = f"\n#endif // CRYPTOPP_{name.upper()}_IMPL_H\n".encode()
        target = VENDOR / "include" / f"{name}_impl.h"
        target.write_bytes(start + COMMENT + data + end)
        source.write_bytes(
            (f'// Crypto++ source wrapper; template implementation is in include/{name}_impl.h.\n'
             f'#include "pch.h"\n'
             f'#include "{name}_impl.h"\n').encode()
        )
    for filename, (before, after) in HEADER_INCLUDES.items():
        exact_replace((VENDOR / "include" / filename), before.encode(), after.encode())
    for filename, replacements in CROSS_INCLUDES.items():
        for before, after in replacements.items():
            exact_replace(VENDOR / filename, before.encode(), after.encode())

    makefile = VENDOR / "GNUmakefile"
    exact_replace(
        makefile,
        b"CPPFLAGS := $(strip $(CRYPTOPP_CPPFLAGS) $(CPPFLAGS))",
        b"CPPFLAGS := $(strip -Iinclude $(CRYPTOPP_CPPFLAGS) $(CPPFLAGS))",
    )
    cross = VENDOR / "GNUmakefile-cross"
    exact_replace(
        cross,
        b"CPPFLAGS ?= -DNDEBUG",
        b"CPPFLAGS ?= -DNDEBUG\nCPPFLAGS += -Iinclude",
    )
    for filename in MSVC:
        project = VENDOR / filename
        data = project.read_bytes()
        # Only the first unconditional All Configurations ItemDefinitionGroup.
        a = data.find(b'<ItemDefinitionGroup Label="All Configurations">')
        if a < 0:
            raise ValueError(f"MSVC project lacks All Configurations group: {filename}")
        b = data.find(b"<ClCompile>", a)
        c = data.find(b"</ClCompile>", b)
        if b < 0 or c < 0:
            raise ValueError(f"Missing All Configurations/ClCompile: {filename}")
        replacement = (b"<ClCompile>\n"
                       b"      <AdditionalIncludeDirectories>$(ProjectDir)include;%(AdditionalIncludeDirectories)</AdditionalIncludeDirectories>")
        if b"AdditionalIncludeDirectories" in data[b:c]:
            raise ValueError(f"MSVC include dirs already configured; review {filename}")
        data = data[:b] + data[b:].replace(b"<ClCompile>", replacement, 1)
        # RC includes resource.h in the new include directory; update resource
        # search directories if the project currently builds the resource file.
        if b'<ResourceCompile Include="cryptopp.rc"' in data:
            a = data.find(b'<ItemDefinitionGroup Label="All Configurations">')
            first = data.find(b"<ResourceCompile>", a)
            end_group = data.find(b"</ItemDefinitionGroup>", a)
            if first >= 0 and first < end_group:
                data = data[:first] + data[first:].replace(
                    b"<ResourceCompile>",
                    b"<ResourceCompile>\n"
                    b"      <AdditionalIncludeDirectories>$(ProjectDir)include;%(AdditionalIncludeDirectories)</AdditionalIncludeDirectories>",
                    1
                )
            else:
                # A file-level AdditionalIncludeDirectories fallback is needed.
                data = data.replace(
                    b'<ResourceCompile Include="cryptopp.rc" />',
                    b'<ResourceCompile Include="cryptopp.rc">\n'
                    b'      <AdditionalIncludeDirectories>$(ProjectDir)include;%(AdditionalIncludeDirectories)</AdditionalIncludeDirectories>\n'
                    b'    </ResourceCompile>',
                    1,
                )
        project.write_bytes(data)
    verify()
    print("P2 APPLY PASS: four installable implementation headers, wrappers, "
          "include rewrites and core include flags")


def verify():
    legacy = maps()
    checked = {}
    for name, group in UNITS.items():
        h = VENDOR / "include" / f"{name}_impl.h"
        cpp = VENDOR / "src" / group / f"{name}.cpp"
        body = impl_bytes(h.name, h.read_bytes())
        if sha(body) != legacy[f"{name}.cpp"]["sha256"]:
            raise ValueError(f"Original implementation body changed: {name}")
        if f'#include "{name}_impl.h"'.encode() not in cpp.read_bytes():
            raise ValueError(f"Source wrapper does not include private header: {name}")
        checked[name] = {
            "body_original_sha256": sha(body),
            "source_wrapper": cpp.relative_to(ROOT).as_posix(),
            "installed_private_header": h.relative_to(ROOT).as_posix(),
        }
    for name, (old, new) in HEADER_INCLUDES.items():
        data = (VENDOR / "include" / name).read_text(encoding="utf-8")
        if old in data or new not in data:
            raise ValueError(f"Header include not rewired: {name}")
    for name, aliases in CROSS_INCLUDES.items():
        data = (VENDOR / name).read_text(encoding="utf-8")
        for old, new in aliases.items():
            if old in data or new not in data:
                raise ValueError(f"CPP include not rewired: {name} ({old})")
    for filename in MSVC:
        text = (VENDOR / filename).read_text(encoding="utf-8")
        if "$(ProjectDir)include" not in text:
            raise ValueError(f"MSVC include dir missing in {filename}")
    mk = (VENDOR / "GNUmakefile").read_text(encoding="utf-8")
    cross = (VENDOR / "GNUmakefile-cross").read_text(encoding="utf-8")
    if "$(strip -Iinclude " not in mk or "CPPFLAGS += -Iinclude" not in cross:
        raise ValueError("GNU Make include flags missing")
    # With an installed flat header directory, every conditional implementation
    # is a *header* in the same directory; no vendor source tree is necessary.
    for name in UNITS:
        if not (VENDOR / "include" / f"{name}_impl.h").is_file():
            raise ValueError(f"Missing installable header for {name}")
    report = {
        "status": "P2_SOURCE_INCLUDE_AUDIT_PASS_NO_BUILD",
        "original_impl_hashes_preserved": checked,
        "header_cpp_edges_replaced": len(HEADER_INCLUDES),
        "cpp_include_sites_replaced": sum(map(len, CROSS_INCLUDES.values())),
        "gnu_make_include_flag": "-Iinclude",
        "msvc_project_include_flag": "$(ProjectDir)include",
        "template_header_staging": "include/*_impl.h are staged together with include/*.h in P5",
        "runtime_compilation": "NOT RUN",
        "known_limitations": [
            "P3/P4 must update paths for actual sources, MASM, PCH and resources.",
            "P5 must install all include/*.h including private *_impl.h.",
            "Installed template-header compilation and runtime regression remain P6.",
            "Source map P0 SHA is a baseline for original implementations, not new wrappers.",
        ],
    }
    EVIDENCE.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"P2 VERIFY PASS: {len(checked)} unmodified implementation bodies; "
          f"{len(HEADER_INCLUDES)} header includes; "
          f"{sum(map(len, CROSS_INCLUDES.values()))} CPP include edges")
    print("P2 BUILD/CI: NOT RUN; P3-P6 remain")
    

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.apply:
        apply()
    else:
        verify()
