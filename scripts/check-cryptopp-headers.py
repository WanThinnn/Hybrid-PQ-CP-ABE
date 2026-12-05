#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify the complete flat Crypto++ installed header inventory and bytes."""

import argparse
import hashlib
from pathlib import Path
import sys


def verify(source, installed):
    expected = {p.name: p for p in source.glob('*.h') if p.is_file()}
    actual = {p.name: p for p in installed.glob('*.h') if p.is_file()}
    if not expected or actual.keys() != expected.keys():
        raise ValueError('Crypto++ header inventory mismatch: '
                         f'missing={sorted(expected.keys() - actual.keys())}, '
                         f'extra={sorted(actual.keys() - expected.keys())}, '
                         f'source_count={len(expected)}')
    changed = [name for name in sorted(expected)
               if hashlib.sha256(expected[name].read_bytes()).digest() !=
               hashlib.sha256(actual[name].read_bytes()).digest()]
    if changed:
        raise ValueError(f'Crypto++ header contents differ: {changed}')
    return len(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('installed', type=Path)
    args = parser.parse_args()
    try:
        count = verify(args.source, args.installed)
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    print(f'PASS Crypto++ installed headers: {count} matching names and SHA-256 hashes')
    return 0


if __name__ == '__main__':
    sys.exit(main())
