# SPDX-License-Identifier: Apache-2.0
"""Frozen v6.1.0 C declarations and actual dynamic symbols remain available."""
import ctypes
import json
from pathlib import Path
import re
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
LIBRARY=Path(sys.argv.pop(1)).resolve()


def declarations(text):
    text=re.sub(r'/\*.*?\*/|//[^\n]*','',text,flags=re.S)
    return {name:re.sub(r'\s+','',decl) for decl,name in
            re.findall(r'LIB_API\s+([^;{}]*?\b(\w+)\s*\([^;{}]*\))\s*;',text)}


class LegacyAbi(unittest.TestCase):
    def test_v610_declarations_and_exports(self):
        baseline=json.loads((ROOT/'tests/fixtures/public-api-v6.1.0.json').read_text())
        current={}
        for header in (ROOT/'include/hybrid_pq_cp_abe').glob('*.h'):
            current.update(declarations(header.read_text(encoding='utf-8')))
        directory=__import__('os').add_dll_directory(str(LIBRARY.parent)) if sys.platform=='win32' else None
        try:
            library=ctypes.CDLL(str(LIBRARY))
            for name,prototype in baseline['declarations'].items():
                with self.subTest(symbol=name):
                    self.assertEqual(current.get(name),prototype)
                    self.assertTrue(getattr(library,name))
        finally:
            if directory:directory.close()


if __name__=='__main__':unittest.main(verbosity=2)
