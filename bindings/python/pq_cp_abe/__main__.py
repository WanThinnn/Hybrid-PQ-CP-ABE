# SPDX-License-Identifier: Apache-2.0
"""Compatibility entry point for python -m pq_cp_abe and console scripts."""
from .cli.main import main

if __name__ == "__main__":
    raise SystemExit(main())
