# SPDX-License-Identifier: Apache-2.0
"""Portable regression fixtures for ELF, PE and WASM hardening gates."""
import importlib.util
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/f'{name}.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module
elf, pe, wasm = (load(name) for name in ('check-elf-hardening','check-windows-hardening','wasm-hardening'))


def elf_image(*, pie=True, now=True, nx=True):
    data = bytearray(512)
    data[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<H', data, 16, 3 if pie else 2)
    struct.pack_into('<Q', data, 32, 64)
    struct.pack_into('<HH', data, 54, 56, 4)
    for i, (typ, flags, offset, size) in enumerate([(3,4,0,0),(0x6474e551,6 if nx else 7,0,0),(0x6474e552,4,0,0),(2,6,400,32)]):
        struct.pack_into('<IIQQQQQQ', data, 64+i*56, typ, flags, offset, 0,0,size,size,8)
    struct.pack_into('<qQ',data,400,30,8 if now else 0)
    return data


def pe_image(*, cfg=True, cet=True, nx=True):
    data = bytearray(2048); data[:2] = b'MZ'
    struct.pack_into('<I', data, 60, 128); data[128:132] = b'PE\0\0'
    struct.pack_into('<HH',data,132,0x8664,1); struct.pack_into('<H',data,148,240)
    opt = 152
    struct.pack_into('<H',data,opt,0x20b)
    struct.pack_into('<H',data,opt+70,0x60 | (0x100 if nx else 0) | (0x4000 if cfg else 0))
    struct.pack_into('<IIII',data,opt+240+8,1024,0x1000,1024,512)
    struct.pack_into('<II',data,opt+112+80,0x1000,148)
    struct.pack_into('<Q',data,512+136,2 if cfg else 0)
    struct.pack_into('<I',data,512+144,0x100 if cfg else 0)
    struct.pack_into('<II',data,opt+112+48,0x1100,28)
    struct.pack_into('<4I',data,768+12,20,4,0,900)
    struct.pack_into('<I',data,900,1 if cet else 0)
    return data


def wasm_image(*, capped=True, extra=False):
    memory = b'\x01' + (b'\x01\x01'+wasm.encode(32768) if capped else b'\x00\x01')
    names = [('run',0),('resume',0),('getsp',0),('mem',2)] + ([('private',0)] if extra else [])
    exports = wasm.encode(len(names))+b''.join(wasm.encode(len(name))+name.encode()+bytes([kind])+b'\x00' for name,kind in names)
    return b'\0asm\x01\0\0\0' + b'\x05'+wasm.encode(len(memory))+memory+b'\x07'+wasm.encode(len(exports))+exports


class BinaryHardening(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.file = Path(self.temp.name)/'candidate'

    def test_elf_requires_full_relro_nx_and_pie(self):
        self.file.write_bytes(elf_image()); self.assertTrue(elf.inspect(self.file,True)['pie'])
        for changes in (dict(pie=False),dict(now=False),dict(nx=False)):
            self.file.write_bytes(elf_image(**changes))
            with self.assertRaises(ValueError): elf.inspect(self.file,True)

    def test_pe_separates_cfg_and_cet_marker(self):
        self.file.write_bytes(pe_image()); self.assertTrue(pe.inspect(self.file,True,True)['cet_compatible'])
        self.file.write_bytes(pe_image(cfg=False)); pe.inspect(self.file)
        with self.assertRaises(ValueError): pe.inspect(self.file,True)
        self.file.write_bytes(pe_image(cet=False)); pe.inspect(self.file,True)
        with self.assertRaises(ValueError): pe.inspect(self.file,True,True)
        self.file.write_bytes(pe_image(nx=False))
        with self.assertRaises(ValueError): pe.inspect(self.file)

    def test_wasm_cap_is_bounded_idempotent_and_keeps_exports(self):
        self.file.write_bytes(wasm_image(capped=False))
        with self.assertRaises(ValueError): wasm.inspect(self.file,wasm.GO_EXPORTS)
        wasm.cap_go(self.file); first=self.file.read_bytes()
        self.assertEqual(wasm.inspect(self.file,wasm.GO_EXPORTS)['maximum_pages'],32768)
        wasm.cap_go(self.file); self.assertEqual(self.file.read_bytes(),first)

    def test_wasm_rejects_private_exports_missing_memory_and_truncation(self):
        self.file.write_bytes(wasm_image(extra=True))
        with self.assertRaises(ValueError): wasm.inspect(self.file,wasm.GO_EXPORTS)
        for data in (b'bad',wasm_image()[:-1],b'\0asm\x01\0\0\0'):
            self.file.write_bytes(data)
            with self.assertRaises((ValueError,IndexError)): wasm.inspect(self.file,wasm.GO_EXPORTS)
        with self.assertRaises(ValueError): wasm.check_imports(b'\x01\x01m\x01n\x02\x00\x01')


if __name__ == '__main__': unittest.main()
