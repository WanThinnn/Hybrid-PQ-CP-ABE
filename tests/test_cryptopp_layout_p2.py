#!/usr/bin/env python3
"""Lightweight P2 regression: include-graph and installed flat-header syntax smoke.

Default checks are source-only. Pass --syntax for compiler -fsyntax-only checks;
no object/library is built, no generated files are kept. Requires g++ or clang++.
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor/cryptopp"
HEADER = VENDOR / "include"
INCLUDE_RE = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.MULTILINE)
PROJECTS = ("cryptlib.vcxproj", "cryptdll.vcxproj", "cryptest.vcxproj", "dlltest.vcxproj")


def graph_check():
    checked = 0
    missing = []
    for directory in (HEADER, VENDOR / "src"):
        paths = directory.rglob("*") if directory.name == "src" else directory.glob("*")
        for file in paths:
            if not file.is_file() or file.suffix not in (".cpp", ".h"):
                continue
            text = file.read_text(encoding="utf-8", errors="replace")
            for name in INCLUDE_RE.findall(text):
                # Quoted includes are resolved relative to the including file,
                # then by explicit -Iinclude, as required by P2.
                # Crypto++ conditionally includes Android NDK cpu-features.h;
                # this header is supplied by the target NDK, not vendored here.
                if name == "cpu-features.h" and file.name == "cpu.cpp":
                    continue
                if not (file.parent / name).is_file() and not (HEADER / name).is_file():
                    missing.append(f"{file.relative_to(ROOT)} -> {name}")
                checked += 1
    if missing:
        raise RuntimeError("Unresolved quoted include(s):\n" + "\n".join(missing[:60]))
    for name in PROJECTS:
        try:
            ET.parse(VENDOR / name)
        except ET.ParseError as exc:
            raise RuntimeError(f"MSVC XML invalid {name}: {exc}") from exc
    print(f"P2 GRAPH PASS: {checked} quoted includes resolve; {len(PROJECTS)} MSVC XML files valid")


def syntax_check():
    compiler = shutil.which("clang++") or shutil.which("g++")
    if not compiler:
        raise RuntimeError("P2 syntax check unavailable: no g++/clang++ on PATH")
    with tempfile.TemporaryDirectory(prefix="cryptopp-p2-") as tmp:
        base = Path(tmp)
        staging = base / "install" / "include" / "cryptopp"
        staging.mkdir(parents=True)
        for header in HEADER.glob("*.h"):
            shutil.copyfile(header, staging / header.name)
        samples = {
            "toolchain-probe.cpp": "int main() { return 0; }\n",
            "normal-headers.cpp": '''#include <cryptopp/aes.h>
#include <cryptopp/gcm.h>
#include <cryptopp/eccrypto.h>
int main() { return 0; }
''',
            "manual-templates.cpp": '''#define CRYPTOPP_MANUALLY_INSTANTIATE_TEMPLATES
#include <cryptopp/algebra.h>
#include <cryptopp/eccrypto.h>
#include <cryptopp/eprecomp.h>
#include <cryptopp/strciphr.h>
int main() { return 0; }
''',
        }
        for name, source in samples.items():
            path = base / name
            path.write_text(source, encoding="utf-8")
            args = [compiler, "-std=c++17", "-fsyntax-only",
                    "-I", str(base / "install" / "include"), str(path)]
            result = subprocess.run(args, cwd=base, capture_output=True,
                                    text=True, timeout=120)
            if result.returncode:
                raise RuntimeError(f"{name} compiler exit={result.returncode}, compiler={compiler}:\n" +
                                   (result.stderr or result.stdout or "(compiler returned no diagnostics)")[-4000:])
            print(f"P2 SYNTAX PASS: {name} from isolated installed flat headers")
    print(f"P2 SYNTAX COMPILER: {compiler}; no object or linked binary produced")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--syntax", action="store_true", help="also compile syntax-only staged consumer headers")
    args = parser.parse_args()
    try:
        graph_check()
        if args.syntax:
            syntax_check()
    except Exception as exc:
        print("P2 ERROR:", exc, file=sys.stderr)
        sys.exit(1)
