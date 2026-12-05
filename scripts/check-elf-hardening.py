#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail closed on missing NX/full RELRO, and require PIE for executables."""
import argparse
import hashlib
import json
from pathlib import Path
import struct


def inspect(path, require_pie=False):
    data = Path(path).read_bytes()
    if data[:6] != b'\x7fELF\x02\x01':
        raise ValueError(f'{path}: expected little-endian ELF64')
    kind = struct.unpack_from('<H', data, 16)[0]
    offset = struct.unpack_from('<Q', data, 32)[0]
    size, count = struct.unpack_from('<HH', data, 54)
    if size < 56:
        raise ValueError('Invalid ELF program-header size')
    segments = [struct.unpack_from('<IIQQQQQQ', data, offset+i*size) for i in range(count)]
    stack = next((p for p in segments if p[0] == 0x6474e551), None)
    tags = []
    for p in segments:
        if p[0] == 2:
            for pos in range(p[2], p[2]+p[5], 16):
                tag, value = struct.unpack_from('<qQ', data, pos)
                if tag == 0:
                    break
                tags.append((tag, value))
    result = dict(path=str(path), sha256=hashlib.sha256(data).hexdigest(),
                  nx_stack=bool(stack and not stack[1] & 1),
                  relro=any(p[0] == 0x6474e552 for p in segments),
                  bind_now=any(t == 24 or (t == 30 and v & 8) or (t == 0x6ffffffb and v & 1) for t, v in tags),
                  pie=kind == 3 and any(p[0] == 3 for p in segments))
    if not all(result[name] for name in ('nx_stack', 'relro', 'bind_now')) or (require_pie and not result['pie']):
        raise ValueError('ELF hardening failed: ' + json.dumps(result))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--executable', type=Path, required=True)
    parser.add_argument('--library', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    report = dict(status='failed')
    try:
        report = dict(status='passed', binaries=[inspect(args.executable, True), inspect(args.library)])
    except Exception as error:
        report['error'] = str(error)
        raise
    finally:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
