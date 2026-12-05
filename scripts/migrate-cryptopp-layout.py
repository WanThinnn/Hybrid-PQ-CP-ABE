#!/usr/bin/env python3
"""Audit and perform the P0/P1 Crypto++ 8.9.0 layout-only migration.

No builds, no source-content edits, and no Git operations. This script must be
run from the repository root and its generated CSV reviewed before --apply.
The CSV is the authoritative old-to-new mapping for later phases.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor/cryptopp"
MODERN_SRC = ROOT / "vendor/cryptopp-modern/src"
PLAN = ROOT / "docs/plan/cryptopp-migrate"
MAP = PLAN / "source-map.csv"
BASELINE = PLAN / "baseline.json"
REPORT = PLAN / "p0-p1-integrity.json"
EXTENSIONS = {".cpp", ".h", ".S", ".asm"}
CATEGORIES = {
    "core", "encoding", "hash", "kdf", "mac", "modes", "pubkey",
    "random", "symmetric", "test", "util",
}
# Not every file has an equivalent in modern: explicitly classify exceptions.
EXCEPTIONS = {
    "adhoc.cpp": "test",
    "adhoc.cpp.proto": "test",
}
GNUTEST = {
    "adhoc.cpp", "test.cpp", "bench1.cpp", "bench2.cpp", "bench3.cpp",
    "datatest.cpp", "dlltest.cpp", "fipsalgt.cpp",
    *{"validat%d.cpp" % n for n in range(11)},
    *{"regtest%d.cpp" % n for n in range(1, 5)},
}
TEMPLATE_IMPL = {
    "algebra.cpp", "eccrypto.cpp", "eprecomp.cpp", "strciphr.cpp",
    "polynomi.cpp", "simple.cpp",
}
ARCH_TOKENS = ("_simd", "_avx", "_sse", "_ppc", "_armv4", "neon_", "arm_")
FIELDNAMES = [
    "old_path", "new_path", "type", "category", "role", "gnu_static_candidate",
    "gnu_test_candidate", "msvc_static", "msvc_dll", "msvc_test",
    "wasm_static_candidate", "arch_notes", "sha256",
]


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for piece in iter(lambda: fh.read(1 << 20), b""):
            h.update(piece)
    return h.hexdigest()


def modern_name_to_category():
    mapping = {}
    for directory in sorted(MODERN_SRC.iterdir()):
        if not directory.is_dir() or directory.name not in CATEGORIES:
            continue
        for path in directory.iterdir():
            if not path.is_file() or path.suffix not in EXTENSIONS:
                continue
            existing = mapping.get(path.name)
            if existing and existing != directory.name:
                raise ValueError("Ambiguous modern categorization: %s" % path.name)
            mapping[path.name] = directory.name
    return mapping


def project_inputs(filename, tag):
    path = VENDOR / filename
    if not path.is_file():
        raise FileNotFoundError(path)
    document = ET.parse(path)
    found = set()
    for node in document.iter():
        if node.tag.endswith("}" + tag) or node.tag == tag:
            name = node.attrib.get("Include", "")
            if name:
                found.add(Path(name.replace("\\", "/")).name)
    return found


def assignments_from_gnu(path):
    body = path.read_text(encoding="utf-8", errors="replace")
    selected = []
    for number, line in enumerate(body.splitlines(), 1):
        if re.match(r"^\s*(SRCS|INCL|TESTSRCS|TESTINCL|DLLSRCS|LIBOBJS|CLEAN_SRCS)\s*[:+?]?=", line):
            selected.append({"line": number, "value": line.strip()})
    return selected


def find_includes():
    pattern = re.compile(r'^\s*#\s*include\s*"([^"]+\.cpp)"', re.MULTILINE)
    relationships = []
    for path in sorted(VENDOR.glob("*")):
        if path.is_file() and path.suffix in {".cpp", ".h"}:
            for match in pattern.finditer(path.read_text(encoding="utf-8", errors="replace")):
                relationships.append({"from": path.name, "included": match.group(1)})
    return relationships


def known_path_consumers():
    # Static evidence inventory. P2-P6 agents must re-scan actual references.
    return [
        "vendor/cryptopp/GNUmakefile",
        "vendor/cryptopp/GNUmakefile-cross",
        "vendor/cryptopp/cryptlib.vcxproj",
        "vendor/cryptopp/cryptdll.vcxproj",
        "vendor/cryptopp/cryptest.vcxproj",
        "vendor/cryptopp/dlltest.vcxproj",
        "vendor/cryptopp/*.vcxproj.filters",
        "vendor/cryptopp/cryptopp.rc",
        "vendor/cryptopp/Doxyfile",
        "vendor/cryptopp/Filelist.txt",
        "vendor/cryptopp/TestScripts/*",
        "scripts/build-deps.sh",
        "scripts/build-deps.ps1",
        "scripts/build-wasm-deps.sh",
        "scripts/native-dependency-cache.py",
        "tests/test_cryptopp_apple_arm_features.py",
        "tests/test_windows_header_install.py",
        ".github/workflows/release.yml",
    ]


def make_inventory():
    modern = modern_name_to_category()
    static = project_inputs("cryptlib.vcxproj", "ClCompile")
    dll = project_inputs("cryptdll.vcxproj", "ClCompile")
    test = project_inputs("cryptest.vcxproj", "ClCompile")
    rows = []
    unmapped = []
    root_files = [p for p in sorted(VENDOR.iterdir()) if p.is_file()]
    root_names = {p.name for p in root_files}
    for path in root_files:
        name = path.name
        ext = path.suffix
        if ext not in EXTENSIONS and name != "adhoc.cpp.proto":
            continue
        if ext == ".h":
            category = "include"
            role = "public-or-internal-header"
            destination = Path("include") / name
        else:
            category = modern.get(name, EXCEPTIONS.get(name))
            if category is None:
                unmapped.append(name)
                continue
            if ext == ".asm" or ext == ".S":
                role = "architecture-assembly"
            elif name.endswith(".proto"):
                role = "test-template"
            elif name == "pch.cpp":
                role = "pch-build-support"
            elif name in TEMPLATE_IMPL:
                role = "library-and-or-template-included"
            elif name in GNUTEST or category == "test":
                role = "test-or-benchmark"
            else:
                role = "library"
            destination = Path("src") / category / name
        candidate = (
            ext == ".cpp" and name not in GNUTEST and
            name not in {"pch.cpp", "simple.cpp"}
        )
        arch = (
            "arch-conditional-verify-original-gnu-and-msvc-flags"
            if ext in {".asm", ".S"} or any(token in name for token in ARCH_TOKENS)
            else ""
        )
        rows.append({
            "old_path": "vendor/cryptopp/" + name,
            "new_path": "vendor/cryptopp/" + destination.as_posix(),
            "type": "h" if ext == ".h" else "cpp" if ext == ".cpp" else
                    "asm" if ext == ".asm" else "S" if ext == ".S" else "support",
            "category": category,
            "role": role,
            "gnu_static_candidate": str(bool(candidate or ext == ".S")).lower(),
            "gnu_test_candidate": str(name in GNUTEST).lower(),
            "msvc_static": str(name in static).lower(),
            "msvc_dll": str(name in dll).lower(),
            "msvc_test": str(name in test).lower(),
            "wasm_static_candidate": str(bool(candidate)).lower(),
            "arch_notes": arch,
            "sha256": digest(path),
        })
    if unmapped:
        raise ValueError("Unmapped legacy source files (do not guess): " + ", ".join(unmapped))
    # Validate distinct canonical destinations and all significant root files.
    destinations = [r["new_path"] for r in rows]
    if len(set(destinations)) != len(destinations):
        raise ValueError("Destination collision detected")
    if len(rows) != len({p for p in root_files if p.suffix in EXTENSIONS or p.name == "adhoc.cpp.proto"}):
        raise ValueError("Root inventory incomplete")
    return rows, {
        "format_version": 1,
        "scope": "Crypto++ 8.9.0 source layout only",
        "source_root": "vendor/cryptopp",
        "mapping_reference": "vendor/cryptopp-modern/src (categories only)",
        "source_counts": dict(Counter(row["type"] for row in rows)),
        "kept_root_files": sorted(root_names - {Path(row["old_path"]).name for row in rows}),
        "gnu_make_baseline": {
            name: assignments_from_gnu(VENDOR / name)
            for name in ("GNUmakefile", "GNUmakefile-cross")
        },
        "msvc_baseline": {
            name: sorted(files)
            for name, files in (
                ("cryptlib.vcxproj", static),
                ("cryptdll.vcxproj", dll),
                ("cryptest.vcxproj", test),
            )
        },
        "include_cpp_edges": find_includes(),
        "known_path_consumers": known_path_consumers(),
        "build_notes": [
            "GNUmakefile lists cryptlib.cpp, cpu.cpp, integer.cpp first for init order.",
            "GNUmakefile applies arch and CRYPTOPP_DISABLE_ASM filters after root wildcard; P3 must preserve evaluated object sets.",
            "WASM uses GNUmakefile static and CRYPTOPP_DISABLE_ASM; P3/P5 must keep portable source set.",
            "Some header or cpp files include cpp implementations directly; P2 must resolve template installed-header behavior.",
            "MSVC static, DLL and cryptest have separate project source lists, precompiled-header and MASM custom rules.",
            "No native/static/DLL/WASM/cryptest build is run in P0/P1.",
        ],
        "intended_text_edits_in_p1": [],
        "source_hashes": {row["old_path"]: row["sha256"] for row in rows},
    }


def save_csv(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDNAMES, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def load_csv():
    with MAP.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames != FIELDNAMES:
            raise ValueError("Source-map CSV schema mismatch")
        return list(reader)


def verify_rows(rows, moved):
    issues = []
    for row in rows:
        old = ROOT / row["old_path"]
        new = ROOT / row["new_path"]
        destination = new if moved else old
        unexpected = old if moved else new
        if not destination.is_file():
            issues.append("Missing " + str(destination))
        elif digest(destination) != row["sha256"]:
            issues.append("SHA mismatch " + str(destination))
        if unexpected.exists():
            issues.append("Unexpected path still exists " + str(unexpected))
    return issues


def prepare():
    if MAP.exists() or BASELINE.exists():
        raise RuntimeError("P0 files already exist: refusing to overwrite baseline")
    rows, baseline = make_inventory()
    PLAN.mkdir(parents=True, exist_ok=True)
    save_csv(MAP, rows)
    BASELINE.write_text(json.dumps(baseline, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("P0 PASS: recorded %s source rows, SHA-256 and GNU/MSVC source inputs" % len(rows))
    print("P0 TYPES:", baseline["source_counts"])
    print("P0 CPP-INCLUDE EDGES:", len(baseline["include_cpp_edges"]))
    print("P0 MANIFEST:", MAP.relative_to(ROOT))
    print("P0 BASELINE:", BASELINE.relative_to(ROOT))


def apply():
    rows = load_csv()
    if not BASELINE.is_file():
        raise RuntimeError("P0 baseline.json missing")
    if verify_rows(rows, moved=False):
        raise RuntimeError("Refusing P1: P0 baseline hashes/paths no longer match")
    moved = []
    try:
        for row in rows:
            old = ROOT / row["old_path"]
            new = ROOT / row["new_path"]
            new.parent.mkdir(parents=True, exist_ok=True)
            old.rename(new)
            moved.append((old, new))
        issues = verify_rows(rows, moved=True)
        if issues:
            raise RuntimeError("P1 post-move verification failed:\n" + "\n".join(issues[:15]))
    except BaseException:
        for old, new in reversed(moved):
            if new.is_file() and not old.exists():
                new.rename(old)
        raise
    report = {
        "status": "P1_SOURCE_MOVE_VERIFIED_ONLY",
        "moved_file_count": len(rows),
        "types": dict(Counter(row["type"] for row in rows)),
        "sha256_matched": len(rows),
        "original_paths_absent": True,
        "unmodified_file_bytes": True,
        "build_tests": "NOT RUN - P2/P3/P4/P5 required",
        "notes": [
            "Only source files and headers relocated, no source content edited.",
            "All old paths must be rewired by P2-P5; builds are expected to be broken until then.",
            "Modern fork only provided layout/category lookup, not replacement implementation.",
        ],
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("P1 PASS: moved %s files, all SHA-256 values equal to P0" % len(rows))
    print("P1 REPORT:", REPORT.relative_to(ROOT))


def verify():
    rows = load_csv()
    issues = verify_rows(rows, moved=True)
    if issues:
        raise RuntimeError("P1 VERIFY FAILED:\n" + "\n".join(issues[:25]))
    print("P1 VERIFY PASS: %s source files match P0 hashes at new paths" % len(rows))
    print("P1 BUILD/CI: NOT RUN, NOT WIRED (P2-P6)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare", action="store_true", help="P0 inventory and frozen mapping")
    parser.add_argument("--apply", action="store_true", help="P1 move files using frozen manifest")
    parser.add_argument("--verify", action="store_true", help="P1 SHA and path validation")
    args = parser.parse_args()
    if sum([args.prepare, args.apply, args.verify]) != 1:
        parser.error("choose exactly one of --prepare/--apply/--verify")
    try:
        if args.prepare:
            prepare()
        elif args.apply:
            apply()
        else:
            verify()
    except Exception as exc:
        print("ERROR:", exc, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
