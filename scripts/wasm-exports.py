"""Export every public C function, plus allocator and CLI entry point."""
import json
import sys
from pathlib import Path
from public_api import public_functions

names = public_functions(sys.argv[1])
Path(sys.argv[2]).write_text(json.dumps(["_malloc", "_free", "_main"] + ["_" + n for n in names]) + "\n")
