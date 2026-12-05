#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build cryptest against a staged native Crypto++ archive, then run v and tv all.

Run after make deps in the configured native toolchain. Outputs and fixture
copies stay under build/artifacts/<platform>/cryptopp-tests; vendor is read-only.
"""

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def copy_file(source, target):
    source, target = Path(source), Path(target)
    if target.is_file() and hashlib.sha256(source.read_bytes()).digest() == hashlib.sha256(target.read_bytes()).digest():
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, target)


def run(command, cwd, log):
    print('Running: ' + subprocess.list2cmdline([str(p) for p in command]), flush=True)
    with log.open('w', encoding='utf-8') as stream:
        result = subprocess.run([str(p) for p in command], cwd=cwd,
                                stdout=stream, stderr=subprocess.STDOUT)
    if result.returncode:
        print('\n'.join(log.read_text(encoding='utf-8', errors='replace').splitlines()[-45:]), file=sys.stderr)
        raise RuntimeError(f'Exit {result.returncode}; see {log}')


def build(args, source, deps, output):
    archive = deps / 'lib/cryptopp' / ('libcryptopp.lib' if args.platform == 'windows' else 'libcryptopp.a')
    if not archive.is_file():
        raise FileNotFoundError(f'Build native dependencies first: {archive}')
    executable = output / 'cryptest.exe'
    if args.platform == 'windows':
        for tool in ('msbuild', 'cl.exe'):
            if not shutil.which(tool):
                raise RuntimeError(f'{tool} requires the configured x64 MSVC developer environment')
        copy_file(archive, output / 'cryptlib.lib')
        run(['msbuild', source / 'cryptest.vcxproj', f'/m:{args.jobs}',
             '/p:Configuration=Release', '/p:Platform=x64',
             f'/p:OutDir={output}{os.sep}', f'/p:IntDir={output / "obj"}{os.sep}',
             f'/p:ForceImportBeforeCppTargets={ROOT / "scripts/cryptopp-test.props"}'],
            ROOT, output / 'build.log')
    else:
        work = output / 'source'
        shutil.copytree(source, work, dirs_exist_ok=True, copy_function=copy_file,
                        ignore=shutil.ignore_patterns('.git', '*.o', '*.obj', '*.a', '*.lib',
                            '*.exe', '*.dll', '*.so', '*.dylib', '*.pdb', '*.tlog', 'adhoc.cpp.copied'))
        copy_file(archive, work / 'libcryptopp.a')
        compiler = 'clang++' if args.platform == 'macos' else 'g++'
        if args.platform == 'macos':
            probe = [sys.executable, str(ROOT / 'scripts/macos-hardening.py'), 'probe',
                     '--compiler', compiler, '--language', 'c++']
            ldflags = os.environ.get('LDFLAGS', '')
        else:
            probe = [sys.executable, str(ROOT / 'scripts/linux-hardening.py'),
                     '--compiler', compiler, '--language', 'c++', '--format', 'flags']
            ldflags = os.environ.get('LDFLAGS', '') + ' -Wl,-z,noexecstack -Wl,-z,relro -Wl,-z,now'
        hardening = subprocess.check_output(probe, cwd=ROOT, text=True).strip()
        # Reuse the exact staged library. Only the upstream TESTOBJS are built;
        # no replacement library or alternate crypto flags enter the SDK.
        run(['make', f'-j{args.jobs}', 'cryptest.exe', 'LIBOBJS=',
             'LINK_LIBRARY=libcryptopp.a', f'CXX={compiler}',
             f'CXXFLAGS=-DNDEBUG -O2 -fPIC {hardening}', f'LDFLAGS={ldflags}'],
            work, output / 'build.log')
        copy_file(work / 'cryptest.exe', executable)
    if not executable.is_file():
        raise FileNotFoundError(executable)
    return executable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--platform', choices=('windows', 'linux', 'macos'), required=True)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--deps-root', type=Path)
    parser.add_argument('--source-root', type=Path, default=ROOT / 'vendor/cryptopp')
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--thorough', action='store_true', help='Run vv instead of v')
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error('--jobs must be positive')
    deps = (args.deps_root or ROOT / 'build/deps' / args.platform).resolve()
    output = (args.output_dir or ROOT / 'build/artifacts' / args.platform / 'cryptopp-tests').resolve()
    source = args.source_root.resolve()
    # Build products must never be placed in the source tree or dependency stage.
    if any(output == base or base in output.parents or output in base.parents for base in (source, deps)):
        parser.error('--output-dir must be separate from source and staged dependencies')
    output.mkdir(parents=True, exist_ok=True)
    try:
        executable = build(args, source, deps, output)
        for name in ('TestData', 'TestVectors'):
            shutil.copytree(source / name, output / name, dirs_exist_ok=True, copy_function=copy_file)
        validation = 'vv' if args.thorough else 'v'
        run([executable, validation], output, output / 'validation.log')
        run([executable, 'tv', 'all'], output, output / 'test-vectors.log')
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1
    print(f'PASS Crypto++ cryptest {validation} and tv all: {executable}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
