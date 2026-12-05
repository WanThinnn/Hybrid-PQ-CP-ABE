#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate exact public exports and verify the final macOS SDK archive."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shlex
import struct
import subprocess
import tempfile
import zipfile

from public_api import public_functions

ROOT = Path(__file__).resolve().parents[1]
HEADER = ROOT / 'include/hybrid_pq_cp_abe/hybrid-pq-cp-abe.h'
ARCHES = {'x86_64': 0x01000007, 'arm64': 0x0100000c}


def cpp_functions(header):
    directory = Path(header).parent
    required = set(re.findall(r'^int\s+(\w+)\s*\(', (directory / 'cpabe-scheme.h').read_text(), re.M))
    optional = set(re.findall(r'^inline\s+[^;{}]*?\b(\w+)\s*\(',
                              (directory / 'common-utils.h').read_text(), re.M))
    return required, optional


def cpp_name(symbol):
    match = re.match(r'^__Z(\d+)', symbol)
    if match:
        start = match.end()
        return symbol[start:start + int(match[1])]
    return None


def select_exports(symbols, header=HEADER):
    symbols = set(symbols)
    required_c = {'_' + name for name in public_functions(header)}
    required_cpp, optional_cpp = cpp_functions(header)
    selected = required_c & symbols
    selected |= {name for name in symbols if cpp_name(name) in required_cpp | optional_cpp}
    missing = sorted(required_c - symbols)
    missing += sorted(required_cpp - {cpp_name(name) for name in selected})
    if not required_c or missing:
        raise ValueError(f'Missing public C/C++ definitions: {missing}')
    if any(re.search(r'[\s*?\[\]]', name) for name in selected):
        raise ValueError('Invalid symbol in exact export list')
    return sorted(selected)


def uleb(data, offset):
    value = shift = 0
    while offset < len(data) and shift < 70:
        byte = data[offset]
        offset += 1
        value |= (byte & 127) << shift
        if not byte & 128:
            return value, offset
        shift += 7
    raise ValueError('Invalid Mach-O ULEB128')


def export_trie(data):
    result = set()
    pending = [(0, '', frozenset())] if data else []
    while pending:
        offset, prefix, ancestors = pending.pop()
        if offset in ancestors or offset >= len(data):
            raise ValueError('Invalid Mach-O export trie')
        terminal, ptr = uleb(data, offset)
        if terminal:
            result.add(prefix)
        ptr += terminal
        count = data[ptr]
        ptr += 1
        for _ in range(count):
            end = data.index(b'\0', ptr)
            edge = data[ptr:end].decode('utf-8')
            child, ptr = uleb(data, end + 1)
            pending.append((child, prefix + edge, ancestors | {offset}))
    return result


def read_macho(path):
    data = Path(path).read_bytes()
    if data[:4] != b'\xcf\xfa\xed\xfe':
        raise ValueError(f'{path}: expected a thin little-endian 64-bit Mach-O')
    _, cpu, subtype, kind, count, size, flags, _ = struct.unpack_from('<8I', data)
    result = dict(cpu=cpu, kind=kind, flags=flags, dependencies=[], rpaths=[],
                  segments=[], defined=set(), undefined=set(), exports=set(), signed=False)
    ptr = 32
    symtab = trie = None
    for _ in range(count):
        cmd, length = struct.unpack_from('<II', data, ptr)
        if length < 8 or ptr + length > 32 + size or ptr + length > len(data):
            raise ValueError('Invalid Mach-O load command')
        if cmd in (12, 13, 0x80000018, 0x8000001f, 0x80000023, 0x8000001c):
            start = ptr + struct.unpack_from('<I', data, ptr + 8)[0]
            name = data[start:data.index(b'\0', start, ptr + length)].decode('utf-8')
            if cmd == 13:
                result['id'] = name
            else:
                result['rpaths' if cmd == 0x8000001c else 'dependencies'].append(name)
        if cmd == 0x19:
            name = data[ptr+8:ptr+24].split(b'\0')[0].decode()
            result['segments'].append((name, struct.unpack_from('<I', data, ptr + 60)[0]))
        if cmd == 2:
            symtab = struct.unpack_from('<4I', data, ptr + 8)
        if cmd in (0x22, 0x80000022):
            trie = struct.unpack_from('<II', data, ptr + 40)
        if cmd == 0x80000033:
            trie = struct.unpack_from('<II', data, ptr + 8)
        if cmd in (0x24, 0x32):
            version = struct.unpack_from('<I', data, ptr + (12 if cmd == 0x32 else 8))[0]
            result['minimum_os'] = tuple((version >> shift) & 255 for shift in (16, 8, 0))
        if cmd == 0x1d:
            start, length_sig = struct.unpack_from('<II', data, ptr + 8)
            result['signed'] = length_sig > 0 and start + length_sig <= len(data)
        ptr += length
    if symtab:
        offset, count, strings, strings_size = symtab
        for i in range(count):
            name, typ, section, desc, value = struct.unpack_from('<IBBHQ', data, offset + i * 16)
            if name >= strings_size or typ & 0xe0 or not typ & 1:
                continue
            start = strings + name
            symbol = data[start:data.index(b'\0', start, strings + strings_size)].decode('utf-8')
            if typ & 0xe == 0:
                result['undefined'].add(symbol)
            elif not typ & 0x10:
                result['defined'].add(symbol)
    if trie:
        start, length = trie
        result['exports'] = export_trie(data[start:start+length])
    return result


def probe(compiler, language):
    flags = ['-fstack-protector-strong']
    with tempfile.TemporaryDirectory(prefix='macos-stack-probe-') as directory:
        output = Path(directory) / 'probe.o'
        source = 'extern void consume(void *); int probe(void) { char b[32]; consume(b); return b[0]; }\n'
        subprocess.run(shlex.split(compiler) + ['-x', language, '-O2', '-Werror', *flags,
                       '-c', '-', '-o', str(output)], input=source, text=True, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        symbols = read_macho(output)['undefined']
        if not any(name.endswith('stack_chk_fail') for name in symbols):
            raise ValueError('Compiler probe did not emit a stack canary check')
    return flags


def check_binary(info, name, arch, deployment_target):
    expected = tuple(map(int, deployment_target.split('.')))
    expected += (0,) * (3 - len(expected))
    if info['cpu'] != ARCHES[arch] or info.get('minimum_os') != expected:
        raise ValueError(f'{name}: architecture/deployment target mismatch')
    if info['flags'] & 0x20000 or any(prot & 6 == 6 for _, prot in info['segments']):
        raise ValueError(f'{name}: executable stack or writable/executable segment')
    if name == 'pq-cp-abe' and (info['kind'] != 2 or not info['flags'] & 0x200000):
        raise ValueError('CLI must be a PIE executable')
    if name.endswith('.dylib') and (info['kind'] != 6 or info.get('id') != '@rpath/' + name):
        raise ValueError(f'{name}: invalid dylib type/install name')
    for path in info['dependencies'] + info['rpaths']:
        if not path.startswith(('/usr/lib/', '/System/Library/', '@rpath/', '@loader_path', '@executable_path')):
            raise ValueError(f'{name}: non-relocatable dependency/search path: {path}')
    if not any(symbol.endswith('stack_chk_fail') for symbol in info['undefined']):
        raise ValueError(f'{name}: no stack protector reference in linked binary')
    if not info['signed']:
        raise ValueError(f'{name}: no embedded code signature')


def verify_package(package, exports_file, arch, deployment_target, header=HEADER):
    expected = set(Path(exports_file).read_text().splitlines())
    if set(select_exports(expected, header)) != expected:
        raise ValueError('Export manifest contains non-public symbols')
    binaries = [package / 'bin/pq-cp-abe', package / 'lib/libhybrid-pq-cp-abe.dylib']
    reports = []
    for binary in binaries:
        info = read_macho(binary)
        check_binary(info, binary.name, arch, deployment_target)
        if binary.suffix == '.dylib' and info['exports'] != expected:
            raise ValueError(f'Export mismatch: missing={sorted(expected-info["exports"])}; '
                             f'unexpected={sorted(info["exports"]-expected)}')
        # Verify after install_name_tool/signing and after ZIP extraction.
        subprocess.run(['codesign', '--verify', '--strict', '--verbose=2', str(binary)], check=True)
        reports.append(dict(path=binary.relative_to(package).as_posix(),
                            sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                            architecture=arch, minimum_os=info['minimum_os'], pie=bool(info['flags'] & 0x200000),
                            exports=len(info['exports']), stack_protector_reference=True,
                            signature='verified (ad-hoc, not publisher identity)'))
    # Force dynamic references to every public non-inline C++ adapter.
    required_cpp, _ = cpp_functions(header)
    with tempfile.TemporaryDirectory(prefix='macos-cpp-abi-') as directory:
        source, output = Path(directory) / 'consumer.cpp', Path(directory) / 'consumer'
        source.write_text('#include <hybrid_pq_cp_abe/cpabe-scheme.h>\n' +
                          ''.join(f'auto volatile keep_{name} = &{name};\n' for name in sorted(required_cpp)) +
                          'int main() { return 0; }\n')
        subprocess.run(['clang++', '-std=c++17', '-I' + str(Path(header).parent.parent), str(source),
                        '-L' + str(package / 'lib'), '-lhybrid-pq-cp-abe',
                        '-Wl,-rpath,' + str(package / 'lib'), '-o', str(output)], check=True)
        subprocess.run([str(output)], check=True)
    return dict(status='passed', binaries=reports, cpp_adapters_linked=len(required_cpp),
                public_export_count=len(expected))


def verify_archive(archive, **kwargs):
    with tempfile.TemporaryDirectory(prefix='macos-package-audit-') as directory:
        with zipfile.ZipFile(archive) as zipped:
            for entry in zipped.infolist():
                name = PurePosixPath(entry.filename)
                if name.is_absolute() or '..' in name.parts or '\\' in entry.filename or ':' in entry.filename:
                    raise ValueError('Unsafe SDK ZIP path')
                if (entry.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError('SDK ZIP must not contain symlinks')
            zipped.extractall(directory)
        packages = [p.parent for p in Path(directory).glob('*/VERSION')]
        if len(packages) != 1:
            raise ValueError('Expected one SDK package root')
        package = packages[0]
        # Python ZIP extraction does not restore Unix executable permissions.
        (package / 'bin/pq-cp-abe').chmod(0o755)
        return verify_package(package, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('probe')
    p.add_argument('--compiler', required=True)
    p.add_argument('--language', choices=('c', 'c++'), required=True)
    p = commands.add_parser('exports')
    p.add_argument('--header', type=Path, default=HEADER)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--objects', nargs='+', type=Path, required=True)
    p = commands.add_parser('verify')
    p.add_argument('--archive', type=Path, required=True)
    p.add_argument('--exports-file', type=Path, required=True)
    p.add_argument('--arch', choices=ARCHES, required=True)
    p.add_argument('--deployment-target', default='12.0')
    p.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'probe':
        print(' '.join(probe(args.compiler, args.language)))
    elif args.command == 'exports':
        objects = [read_macho(obj) for obj in args.objects]
        if any(obj['kind'] != 1 for obj in objects):
            raise ValueError('Export generation requires core Mach-O object files')
        if not any(name.endswith('stack_chk_fail') for obj in objects for name in obj['undefined']):
            raise ValueError('Core objects contain no stack protector reference')
        symbols = set().union(*(obj['defined'] for obj in objects))
        content = '\n'.join(select_exports(symbols, args.header)) + '\n'
        args.output.parent.mkdir(parents=True, exist_ok=True)
        if not args.output.exists() or args.output.read_text() != content:
            temporary = args.output.with_suffix('.tmp')
            temporary.write_text(content)
            temporary.replace(args.output)
    else:
        report = dict(status='failed')
        try:
            report = verify_archive(args.archive, exports_file=args.exports_file, arch=args.arch,
                                    deployment_target=args.deployment_target)
        except Exception as error:
            report['error'] = str(error)
            raise
        finally:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
