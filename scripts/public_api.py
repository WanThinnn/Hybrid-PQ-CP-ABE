"""Collect public C declarations from the SDK's local header include graph."""
from pathlib import Path
import re


def public_functions(header):
    visited, result = set(), []

    def read(path):
        path = Path(path).resolve()
        if path in visited:
            return
        visited.add(path)
        source = path.read_text(encoding='utf-8')
        result.extend(re.findall(r'^\s*LIB_API[ \t]+[^;{}]*?\b(\w+)\s*\(', source, re.M))
        for include in re.findall(r'^\s*#include\s+"([^"]+)"', source, re.M):
            child = path.parent / include
            if child.is_file():
                read(child)

    read(header)
    return list(dict.fromkeys(result))
