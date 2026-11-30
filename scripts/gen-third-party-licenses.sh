#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Generate THIRD_PARTY_LICENSES.txt from vendored and Rust dependencies.
# Run from the repository root:
#   bash scripts/gen-third-party-licenses.sh [output_file]
#
# Exit code 1 means at least one required vendor license is missing. Release CI
# intentionally treats that as a hard failure.
set -u

OUT="${1:-THIRD_PARTY_LICENSES.txt}"
MISSING=0
: > "$OUT"

section() {
  {
    echo
    echo "================================================================"
    echo "$1"
    echo "================================================================"
  } >> "$OUT"
}

add_component() {
  local name="$1" spdx="$2" file="$3"
  section "$name  [$spdx]"
  if [ -f "$file" ]; then
    echo "(license file: $file)" >> "$OUT"
    echo >> "$OUT"
    cat "$file" >> "$OUT"
  else
    echo "MISSING LICENSE FILE: $file" >> "$OUT"
    echo "MISSING: $name -> $file" >&2
    MISSING=1
  fi
}

add_component "circl (Cloudflare)" "BSD-3-Clause" "vendor/circl/LICENSE"
add_component "liboqs (Open Quantum Safe)" "MIT; submodules may carry additional terms below" "vendor/liboqs/LICENSE.txt"
add_component "Crypto++ (Wei Dai and contributors)" "BSL-1.0" "vendor/cryptopp/License.txt"
add_component "CoverCrypt (Cosmian)" "BUSL-1.1; source-available; production use is restricted" "vendor/cover_crypt/LICENSE.md"
add_component "underskrift / pqc-underskrift (Kushal Das; fork maintained by Elio/WanThinnn)" "BSD-2-Clause" "vendor/pqc-underskrift/LICENSE"
add_component "rabe (Fraunhofer AISEC; fork maintained by Elio/WanThinnn)" "MIT" "vendor/rabe/LICENSE"
add_component "SDK-owned AC17 CP-ABE FFI" "Apache-2.0" "LICENSE"

if [ -d vendor/liboqs/src ]; then
  section "liboqs: license files from bundled submodules"
  while IFS= read -r file; do
    echo "--- $file ---" >> "$OUT"
    cat "$file" >> "$OUT"
    echo >> "$OUT"
  done < <(find vendor/liboqs/src \( -iname 'LICENSE*' -o -iname 'COPYING*' \) -type f | sort)
fi

section "Rust dependency inventory and license texts"
python3 - "$OUT" <<'PY'
from pathlib import Path
import json
import subprocess
import sys

out = Path(sys.argv[1])
manifests = [
    Path("bindings/ffi/rabe/Cargo.toml"),
    Path("bindings/ffi/covercrypt/Cargo.toml"),
    Path("bindings/ffi/pqc-underskrift/Cargo.toml"),
]
packages = {}
cargo = ["cargo"]
try:
    toolchains = subprocess.check_output(
        ["rustup", "toolchain", "list"], text=True, encoding="utf-8", stderr=subprocess.DEVNULL
    )
    if any(line.split()[0].startswith("stable-") for line in toolchains.splitlines() if line.strip()):
        cargo = ["cargo", "+stable"]
except (FileNotFoundError, subprocess.CalledProcessError):
    pass

for manifest in manifests:
    if not manifest.is_file():
        raise SystemExit(f"Missing Cargo manifest: {manifest}")
    raw = subprocess.check_output(
        cargo + ["metadata", "--format-version", "1", "--locked", "--manifest-path", str(manifest)],
        text=True,
        encoding="utf-8",
    )
    for package in json.loads(raw)["packages"]:
        packages[package["id"]] = package

def license_files(root: Path):
    names = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        upper = path.name.upper()
        if upper.startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE")):
            names.append(path)
    return sorted(names)

rabe_seen = False
with out.open("a", encoding="utf-8") as stream:
    for package in sorted(packages.values(), key=lambda item: (item["name"].lower(), item["version"])):
        source = Path(package["manifest_path"]).parent
        expression = package.get("license") or "NO SPDX EXPRESSION DECLARED"
        stream.write(f"\n--- {package['name']} {package['version']} [{expression}] ---\n")
        files = license_files(source)
        explicit = package.get("license_file")
        if explicit:
            candidate = source / explicit
            if candidate.is_file() and candidate not in files:
                files.append(candidate)
        for file in sorted(set(files)):
            stream.write(f"\n(file: {file.name})\n\n")
            stream.write(file.read_text(encoding="utf-8", errors="replace"))
            stream.write("\n")
        if package["name"] == "rabe":
            rabe_seen = True
            if "MIT" not in expression.upper():
                raise SystemExit(f"Expected the rabe crate to declare MIT-compatible licensing, got: {expression}")
            if not files:
                raise SystemExit("The rabe crate was found but no license text was available in its package source.")

if not rabe_seen:
    raise SystemExit("The rabe crate was not present in the resolved Rust dependency graph.")
PY
PY_STATUS=$?
if [ "$PY_STATUS" -ne 0 ]; then
  MISSING=1
fi

section "Important licensing notes"
cat >> "$OUT" <<'EOF'
The Apache-2.0 license at the repository root applies only to original
Hybrid PQ-CP-ABE project code for which the project has licensing authority.
Vendored and transitive dependencies retain their own licenses.

CoverCrypt is distributed under the vendored BUSL-1.1 terms. Its Additional
Use Grant states that production use may not exceed a total of 4 vCPUs on
virtual machines or 2 physical cores on bare-metal machines, and that this
grant does not include offering the Licensed Work to third parties. Consult
vendor/cover_crypt/LICENSE.md for the controlling text.

This generated file is informational and does not relicense any third-party
component.
EOF

if [ "$MISSING" -ne 0 ]; then
  echo "Generated $OUT, but one or more required licenses are missing." >&2
  exit 1
fi

echo "Generated $OUT"
