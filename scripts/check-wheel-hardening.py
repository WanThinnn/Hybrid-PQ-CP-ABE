#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Inspect SDK-owned binaries in an isolated, installed final wheel."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify(directory, platform, arch, deployment_target='12.0'):
    libraries = Path(directory) / 'pq_cp_abe' / '_libs'
    suffix = {'linux': 'so', 'windows': 'dll', 'macos': 'dylib'}[platform]
    core = libraries / ('libhybrid-pq-cp-abe.' + suffix)
    if not core.is_file():
        raise ValueError('Installed wheel is missing its core runtime')
    if platform == 'linux':
        report = load('check-elf-hardening').inspect(core)
        reports = [report]
    elif platform == 'windows':
        inspect = load('check-windows-hardening').inspect
        reports = [inspect(core, require_cfg=True, require_cet=os.environ.get('WINDOWS_CET') == '1'),
                   inspect(libraries / 'libcircl_ffi.dll')]
    else:
        mac = load('macos-hardening')
        info = mac.read_macho(core)
        mac.check_binary(info, core.name, arch, deployment_target)
        selected = set(mac.select_exports(info['exports']))
        if info['exports'] != selected:
            raise ValueError('Installed wheel core exports non-public symbols')
        reports = [dict(path=str(core), architecture=arch, minimum_os=info['minimum_os'],
                        public_exports=len(selected), stack_protector_reference=True)]
        # Also verify signatures on any dependencies delocate bundled.
        for binary in sorted(Path(directory).rglob('*.dylib')):
            subprocess.run(['codesign', '--verify', '--strict', '--verbose=2', str(binary)], check=True)
        reports[0]['signature'] = 'verified (not publisher identity)'
    for report in reports:
        report['sha256'] = hashlib.sha256(Path(report['path']).read_bytes()).hexdigest()
    return dict(status='passed', platform=platform, arch=arch, binaries=reports,
                scope='SDK-owned wheel runtimes after repair and isolated installation',
                circl_cfg_exception='Go/MinGW CIRCL has no CFG; core CFG remains required' if platform == 'windows' else None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--platform', choices=('linux', 'windows', 'macos'), required=True)
    parser.add_argument('--arch', choices=('x86_64', 'arm64'), required=True)
    parser.add_argument('--deployment-target', default='12.0')
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    report = dict(status='failed', platform=args.platform, arch=args.arch)
    try:
        report = verify(args.directory, args.platform, args.arch, args.deployment_target)
    except Exception as error:
        report['error'] = str(error)
        raise
    finally:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
