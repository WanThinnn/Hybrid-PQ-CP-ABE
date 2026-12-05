# SPDX-License-Identifier: Apache-2.0
"""Final-wheel binary regressions using real ELF/PE/Mach-O layouts."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from test_binary_hardening import elf_image, pe_image
from test_macos_hardening import macho

spec = importlib.util.spec_from_file_location('wheel_gate', ROOT / 'scripts/check-wheel-hardening.py')
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class WheelHardening(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.libraries = self.root / 'pq_cp_abe/_libs'
        self.libraries.mkdir(parents=True)

    def test_linux_repaired_core_requires_nx_and_full_relro(self):
        core = self.libraries / 'libhybrid-pq-cp-abe.so'
        core.write_bytes(elf_image(pie=False))
        self.assertEqual(gate.verify(self.root, 'linux', 'x86_64')['status'], 'passed')
        for change in (dict(now=False), dict(nx=False)):
            core.write_bytes(elf_image(pie=False, **change))
            with self.assertRaises(ValueError): gate.verify(self.root, 'linux', 'x86_64')

    def test_windows_core_requires_cfg_but_circl_exception_is_explicit(self):
        core = self.libraries / 'libhybrid-pq-cp-abe.dll'
        circl = self.libraries / 'libcircl_ffi.dll'
        core.write_bytes(pe_image())
        circl.write_bytes(pe_image(cfg=False))
        report = gate.verify(self.root, 'windows', 'x86_64')
        self.assertIn('no CFG', report['circl_cfg_exception'])
        core.write_bytes(pe_image(cfg=False))
        with self.assertRaises(ValueError): gate.verify(self.root, 'windows', 'x86_64')
        core.write_bytes(pe_image(cet=False))
        with patch.dict(os.environ, WINDOWS_CET='1'), self.assertRaises(ValueError):
            gate.verify(self.root, 'windows', 'x86_64')

    def test_macos_repaired_exports_canary_arch_and_signature_are_enforced(self):
        mac = gate.load('macos-hardening')
        symbols = {'_' + name for name in mac.public_functions(mac.HEADER)}
        required, _ = mac.cpp_functions(mac.HEADER)
        symbols |= {f'__Z{len(name)}{name}v' for name in required}
        core = self.libraries / 'libhybrid-pq-cp-abe.dylib'
        core.write_bytes(macho(symbols))
        with patch.object(gate.subprocess, 'run') as run:
            self.assertEqual(gate.verify(self.root, 'macos', 'x86_64')['status'], 'passed')
            self.assertEqual(run.call_args.args[0][:3], ['codesign', '--verify', '--strict'])
            with self.assertRaises(ValueError): gate.verify(self.root, 'macos', 'arm64')
            for image in (macho(symbols | {'_private_runtime'}), macho(symbols, canary=False), macho(symbols - {'_getVersion'})):
                core.write_bytes(image)
                with self.assertRaises(ValueError): gate.verify(self.root, 'macos', 'x86_64')
        core.write_bytes(macho(symbols))
        with patch.object(gate.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'codesign')):
            with self.assertRaises(subprocess.CalledProcessError): gate.verify(self.root, 'macos', 'x86_64')

    def test_failed_gate_keeps_failure_report(self):
        report = self.root / 'report.json'
        args = ['gate', '--directory', str(self.root), '--platform', 'linux', '--arch', 'x86_64', '--report', str(report)]
        with patch.object(sys, 'argv', args), self.assertRaises(ValueError): gate.main()
        self.assertIn('"status": "failed"', report.read_text())


if __name__ == '__main__':
    unittest.main()
