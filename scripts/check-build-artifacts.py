#!/usr/bin/env python3
"""Require prebuilt native artifacts without triggering dependency builds."""

import sys
from pathlib import Path


def main() -> int:
    missing = [path for path in sys.argv[1:] if not Path(path).is_file()]
    if missing:
        print("Missing build artifacts:", file=sys.stderr)
        for path in missing:
            print(f"  {path}", file=sys.stderr)
        print("Run 'make' first, then retry the test.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
