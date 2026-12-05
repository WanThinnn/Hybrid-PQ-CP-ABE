#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only Crypto++ source/package checks, independent of migration plans or Git.

Also works on an extracted Filelist source archive. No build, repair or rewrite
mode is provided. The four pinned hashes preserve the template bodies of the
vendored Crypto++ 8.9.0 integration; deliberate implementation updates must
review and update those expectations.
"""
import argparse
from collections import Counter
import hashlib
from pathlib import Path, PurePosixPath
import re
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
PROJECTS = ('cryptlib', 'cryptdll', 'cryptest', 'dlltest')
LAYOUT = ('ALL_CPP', 'HEADERS', 'ARM_ASM', 'MASM')
REGENERABLE = 'src/test/adhoc.cpp'
PROTOTYPE = 'src/test/adhoc.cpp.proto'
IMPL = {
    'algebra': ('core', 'ce6317c67f05873cbe0dee239badf1905103df68c4c920a856a90b98db585e86'),
    'eccrypto': ('pubkey', 'f4dee866df2180bc1e5aa0469543e24537868b6326722e68ecf4ed1cf310e41f'),
    'eprecomp': ('pubkey', '83b6a148de6ba81e7091cfb1ea04dfa7dbc4ffae6175278519b02ce12501712f'),
    'strciphr': ('core', '9ae07ea0139f7301fd6332f3795874e941d7d59b04a51f93c9e48afdc98fb635'),
}
NS = {'m': 'http://schemas.microsoft.com/developer/msbuild/2003'}


def safe_path(name):
    path = PurePosixPath(name)
    if not name or '\\' in name or ':' in name or path.is_absolute() or '..' in path.parts:
        raise ValueError(f'Unsafe source path: {name}')
    return name


def manifest(source):
    text = (source / 'source-layout.mk').read_text(encoding='utf-8').replace('\\\n', ' ')
    groups = {}
    for kind in LAYOUT:
        match = re.search(r'^CRYPTOPP_LAYOUT_' + kind + r'\s*:=\s*(.*)$', text, re.MULTILINE)
        if not match:
            raise ValueError(f'Missing manifest group: {kind}')
        names = [safe_path(name) for name in match.group(1).split()]
        duplicates = [name for name, count in Counter(names).items() if count > 1]
        if not names or duplicates:
            raise ValueError(f'Empty/duplicate manifest group {kind}: {duplicates}')
        groups[kind] = names
    expected = [name for names in groups.values() for name in names]
    duplicates = [name for name, count in Counter(Path(p).name for p in expected).items() if count > 1]
    if duplicates:
        raise ValueError(f'Duplicate source basenames: {duplicates}')
    actual = {p.relative_to(source).as_posix() for sub in ('src', 'include')
              for p in (source / sub).rglob('*') if p.is_file() and p.suffix in ('.cpp', '.h', '.asm', '.S')}
    if REGENERABLE not in actual and (source / PROTOTYPE).is_file():
        actual.add(REGENERABLE)
    if set(expected) != actual:
        raise ValueError(f'Manifest inventory mismatch: missing={sorted(set(expected) - actual)}, '
                         f'extra={sorted(actual - set(expected))}')
    for kind, suffix, parent in (('ALL_CPP', '.cpp', 'src/'), ('HEADERS', '.h', 'include/'),
                                 ('ARM_ASM', '.S', 'src/'), ('MASM', '.asm', 'src/')):
        if any(not name.startswith(parent) or Path(name).suffix != suffix for name in groups[kind]):
            raise ValueError(f'Wrong source kind/location in manifest group {kind}')
    if any((source / Path(name).name).is_file() for name in expected):
        raise ValueError('Obsolete flat source/header remains at vendor root')
    return groups


def filelist(source, groups):
    entries = [line.strip() for line in (source / 'Filelist.txt').read_text(encoding='utf-8').splitlines()
               if line.strip() and not line.lstrip().startswith('#')]
    if len(entries) != len(set(entries)):
        raise ValueError('Duplicate Filelist entries')
    forbidden = {'.user', '.suo', '.sdf', '.pyc', '.obj', '.o', '.a', '.lib', '.dll', '.exe', '.pdb'}
    for name in entries:
        safe_path(name)
        if Path(name).suffix.lower() in forbidden or '__pycache__' in PurePosixPath(name).parts:
            raise ValueError(f'Local settings/build output in Filelist: {name}')
        if not (source / name).is_file():
            raise ValueError(f'Missing Filelist entry: {name}')
    required = {name for names in groups.values() for name in names} - {REGENERABLE}
    required |= {PROTOTYPE, 'source-layout.mk', 'License.txt', 'GNUmakefile', 'GNUmakefile-cross', 'cryptopp.rc'}
    required |= {name + suffix for name in PROJECTS for suffix in ('.vcxproj', '.vcxproj.filters')}
    missing = sorted(required - set(entries))
    if missing:
        raise ValueError(f'Required sources absent from Filelist: {missing}')
    return entries


def templates_and_includes(source):
    comment = '// Crypto++ template-implementation unit; the body below is unchanged from 8.9.0.\n'
    for name, (group, original_hash) in IMPL.items():
        guard = f'CRYPTOPP_{name.upper()}_IMPL_H'
        prefix = f'#ifndef {guard}\n#define {guard}\n{comment}'.encode()
        suffix = f'\n#endif // {guard}\n'.encode()
        # Git may check text files out as CRLF on Windows. Compare canonical
        # source bytes; any implementation change beyond line endings fails.
        data = (source / 'include' / f'{name}_impl.h').read_bytes().replace(b'\r\n', b'\n')
        if not data.startswith(prefix) or not data.endswith(suffix):
            raise ValueError(f'Malformed implementation header: {name}')
        if hashlib.sha256(data[len(prefix):-len(suffix)]).hexdigest() != original_hash:
            raise ValueError(f'Pinned implementation body changed: {name}')
        for path in (source / 'include' / f'{name}.h', source / 'src' / group / f'{name}.cpp'):
            text = path.read_text(encoding='utf-8')
            if f'"{name}_impl.h"' not in text or f'"{name}.cpp"' in text:
                raise ValueError(f'Broken implementation include: {path.name}')
    checked = 0
    for sub in ('include', 'src'):
        for path in (source / sub).rglob('*'):
            if not path.is_file() or path.suffix not in ('.h', '.cpp'):
                continue
            for name in re.findall(r'^\s*#\s*include\s*"([^"]+)"', path.read_text(encoding='utf-8'), re.MULTILINE):
                if name == 'cpu-features.h' and path.name == 'cpu.cpp':
                    continue  # Supplied by the Android NDK on that target.
                if not (path.parent / name).is_file() and not (source / 'include' / name).is_file():
                    raise ValueError(f'Unresolved include: {path.relative_to(source)} -> {name}')
                checked += 1
    return checked


def projects(source):
    for name in PROJECTS:
        members = set()
        for extension in ('.vcxproj', '.vcxproj.filters'):
            tree = ET.parse(source / (name + extension))
            items = set()
            for node in tree.iter():
                tag = node.tag.rsplit('}', 1)[-1]
                if tag not in ('ClCompile', 'ClInclude', 'CustomBuild', 'ResourceCompile', 'None'):
                    continue
                value = node.attrib.get('Include', '').replace('\\', '/')
                if not value:
                    continue
                if value == REGENERABLE and (source / PROTOTYPE).is_file():
                    pass
                elif (value.startswith(('src/', 'include/')) or Path(value).suffix in ('.cpp', '.h', '.asm', '.S', '.rc')) and not (source / safe_path(value)).is_file():
                    raise ValueError(f'{name}{extension}: unresolved source {value}')
                items.add((tag, value))
            if extension == '.vcxproj':
                members = items
                if '$(ProjectDir)include' not in (source / (name + extension)).read_text(encoding='utf-8'):
                    raise ValueError(f'{name}: C++ include search path missing')
            elif items - members:
                raise ValueError(f'{name}: orphan filter entries {sorted(items - members)}')
        if name == 'cryptlib':
            tree = ET.parse(source / 'cryptlib.vcxproj')
            adhoc = tree.find(".//m:CustomBuild[@Include='src\\test\\adhoc.cpp.proto']", NS)
            if adhoc is None or '"$(ProjectDir)src\\test\\adhoc.cpp"' not in adhoc.findtext('m:Command', '', NS) or not adhoc.findtext('m:Outputs', '', NS).startswith('$(IntDir)adhoc.cpp.copied;'):
                raise ValueError('Stale MSVC adhoc generator paths')
    for name in ('GNUmakefile', 'GNUmakefile-cross'):
        text = (source / name).read_text(encoding='utf-8')
        if not all(token in text for token in ('include source-layout.mk', 'CRYPTOPP_LAYOUT_ALL_CPP', 'include/*.h')):
            raise ValueError(f'{name}: source/header mapping missing')
        include_flag = '$(strip -Iinclude ' if name == 'GNUmakefile' else 'CPPFLAGS += -Iinclude'
        if include_flag not in text:
            raise ValueError(f'{name}: compiler include search path missing')


def verify(source):
    groups = manifest(source)
    entries = filelist(source, groups)
    includes = templates_and_includes(source)
    projects(source)
    return {'cpp': len(groups['ALL_CPP']), 'headers': len(groups['HEADERS']),
            'assembly': len(groups['ARM_ASM']) + len(groups['MASM']),
            'filelist': len(entries), 'includes': includes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=ROOT / 'vendor/cryptopp')
    args = parser.parse_args()
    try:
        counts = verify(args.source.resolve())
    except (OSError, ValueError, ET.ParseError) as error:
        print(f'Crypto++ layout check failed: {error}', file=sys.stderr)
        return 1
    print('PASS Crypto++ source/package layout: ' + ', '.join(f'{key}={value}' for key, value in counts.items()))
    return 0


if __name__ == '__main__':
    sys.exit(main())
