#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bound Go linear memory and audit exact WASM exports/memory declarations."""
import argparse
import hashlib
import json
from pathlib import Path
from public_api import public_functions

MAX_PAGES = 32768  # 2 GiB per runtime, wasm32.
CORE_HELPERS = {'memory','__wasm_call_ctors','__main_argc_argv','main','__indirect_function_table',
                'malloc','free','realloc','htonl','htons','ntohs','__trap',
                '_emscripten_stack_restore','_emscripten_stack_alloc','emscripten_stack_get_current'}
GO_EXPORTS = {'run','resume','getsp','mem'}


def read(data, pos):
    value = shift = 0
    while pos < len(data) and shift <= 35:
        byte = data[pos]; pos += 1
        value |= (byte & 127) << shift
        if not byte & 128: return value, pos
        shift += 7
    raise ValueError('Invalid WASM unsigned LEB128')


def encode(value):
    result = bytearray()
    while True:
        byte = value & 127; value >>= 7
        result.append(byte | (128 if value else 0))
        if not value: return bytes(result)


def sections(data):
    if data[:8] != b'\0asm\x01\0\0\0': raise ValueError('Expected WASM v1')
    pos = 8
    seen = set()
    while pos < len(data):
        kind = data[pos]
        if kind and kind in seen: raise ValueError('Duplicate WASM section')
        seen.add(kind)
        size, start = read(data, pos+1)
        if start + size > len(data): raise ValueError('Truncated WASM section')
        yield kind, data[start:start+size]
        pos = start + size


def memory(payload):
    count, pos = read(payload, 0)
    if count != 1: raise ValueError('Expected exactly one defined linear memory')
    flags, pos = read(payload, pos)
    if flags not in (0, 1): raise ValueError('Unsupported shared/memory64 memory')
    minimum, pos = read(payload, pos)
    maximum = None
    if flags & 1: maximum, pos = read(payload, pos)
    if pos != len(payload): raise ValueError('Unexpected memory-section bytes')
    return minimum, maximum


def check_imports(payload):
    count, pos = read(payload, 0)
    for _ in range(count):
        for _ in range(2):
            size, pos = read(payload, pos); pos += size
        typ = payload[pos]; pos += 1
        if typ == 0: _, pos = read(payload, pos)
        elif typ == 2: raise ValueError('Imported linear memory is outside the SDK private-memory profile')
        elif typ == 1:
            pos += 1
            flags, pos = read(payload, pos); _, pos = read(payload, pos)
            if flags & 1: _, pos = read(payload, pos)
        elif typ == 3: pos += 2
        elif typ == 4:
            pos += 1; _, pos = read(payload, pos)
        else: raise ValueError('Unknown WASM import type')


def cap_go(path):
    path = Path(path)
    data = path.read_bytes()
    output = data[:8]
    found = False
    for kind, payload in sections(data):
        if kind == 2:
            check_imports(payload)
        if kind == 5:
            if found: raise ValueError('Duplicate memory section')
            found = True
            minimum, maximum = memory(payload)
            maximum = min(maximum if maximum is not None else MAX_PAGES, MAX_PAGES)
            if minimum > maximum: raise ValueError('Go initial memory exceeds SDK maximum')
            payload = b'\x01\x01' + encode(minimum) + encode(maximum)
        output += bytes([kind]) + encode(len(payload)) + payload
    if not found: raise ValueError('Go module has no defined memory')
    temporary = path.with_suffix('.hardening-tmp')
    temporary.write_bytes(output)
    temporary.replace(path)


def inspect(path, expected, helpers=()):
    data = Path(path).read_bytes()
    exports = set()
    limits = None
    for kind, payload in sections(data):
        if kind == 2: check_imports(payload)
        if kind == 5:
            if limits is not None: raise ValueError('Duplicate memory section')
            limits = memory(payload)
        if kind == 7:
            count, pos = read(payload, 0)
            for _ in range(count):
                size, pos = read(payload, pos)
                name = payload[pos:pos+size].decode('utf-8'); pos += size
                typ = payload[pos]; pos += 1
                index, pos = read(payload, pos)
                if name in expected and typ != (2 if name == 'mem' else 0):
                    raise ValueError('Wrong public WASM export kind')
                if name in exports: raise ValueError('Duplicate export')
                exports.add(name)
    missing, extra = set(expected)-exports, exports-set(expected)-set(helpers)
    if missing or extra: raise ValueError(f'WASM exports mismatch: missing={sorted(missing)}, unexpected={sorted(extra)}')
    if limits is None or limits[1] is None or not limits[0] <= limits[1] <= MAX_PAGES:
        raise ValueError('WASM linear memory lacks the required maximum')
    return dict(path=str(path), sha256=hashlib.sha256(data).hexdigest(),
                exports=len(exports), initial_pages=limits[0], maximum_pages=limits[1])


def verify(directory, header):
    directory = Path(directory)
    expected = set(public_functions(header)) | {'malloc', 'free'}
    core = inspect(directory/'hybrid-pq-cp-abe.wasm', expected, CORE_HELPERS)
    go = inspect(directory/'circl_ffi.wasm', GO_EXPORTS)
    if (directory/'tkn20.wasm').read_bytes() != (directory/'circl_ffi.wasm').read_bytes():
        raise ValueError('Legacy Go alias differs from CIRCL runtime')
    return dict(status='passed', runtimes=[core, go],
                note='Per-module 2 GiB ceiling; independent runtimes do not share an aggregate heap quota')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cap-go', type=Path)
    parser.add_argument('--directory', type=Path)
    parser.add_argument('--header', type=Path, default=Path(__file__).resolve().parents[1]/'include/hybrid_pq_cp_abe/hybrid-pq-cp-abe.h')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.cap_go:
        cap_go(args.cap_go)
    elif args.directory and args.report:
        report = dict(status='failed')
        try: report = verify(args.directory, args.header)
        except Exception as error:
            report['error'] = str(error)
            raise
        finally:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2)+'\n')
        print(json.dumps(report, indent=2))
    else:
        parser.error('Use --cap-go or --directory with --report')


if __name__ == '__main__': main()
