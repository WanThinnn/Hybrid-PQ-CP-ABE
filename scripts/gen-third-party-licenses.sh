#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Generate THIRD_PARTY_LICENSES.txt from vendored, Rust, and Go dependencies.
# Run from the repository root:
#   bash scripts/gen-third-party-licenses.sh [output_file]
#
# Exit code 1 means a required vendor or resolved dependency license is missing.
# Release CI intentionally treats that as a hard failure.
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

extra_licenses() {
  local title="$1" root="$2" top="${3:-}"
  [ -d "$root" ] || return 0
  section "$title"
  while IFS= read -r file; do
    [ -n "$top" ] && [ "$file" = "$top" ] && continue
    echo "--- $file ---" >> "$OUT"
    cat "$file" >> "$OUT"
    echo >> "$OUT"
  done < <(find "$root" \( -path '*/target' -o -path '*/node_modules' -o -path '*/.git' \) -prune -o \
            \( -iname 'LICENSE*' -o -iname 'LICENCE*' -o -iname 'COPYING*' -o -iname 'NOTICE*' -o -iname 'UNLICENSE*' \) \
            -type f -print | sort)
}

add_component "circl (Cloudflare)" "BSD-3-Clause" "vendor/circl/LICENSE"
add_component "liboqs (Open Quantum Safe)" "MIT; submodules may carry additional terms below" "vendor/liboqs/LICENSE.txt"
add_component "Crypto++ (Wei Dai and contributors)" "BSL-1.0" "vendor/cryptopp/License.txt"
add_component "CoverCrypt (Cosmian)" "BUSL-1.1; source-available; production use is restricted" "vendor/cover_crypt/LICENSE.md"
add_component "underskrift / pqc-underskrift (Kushal Das; fork maintained by Elio/WanThinnn)" "BSD-2-Clause" "vendor/pqc-underskrift/LICENSE"
add_component "rabe (Fraunhofer AISEC; fork maintained by Elio/WanThinnn)" "MIT" "vendor/rabe/LICENSE"
add_component "SDK-owned AC17 CP-ABE FFI" "Apache-2.0" "LICENSE"

extra_licenses "liboqs: license files from bundled submodules" vendor/liboqs/src
extra_licenses "circl: license files from bundled submodules" vendor/circl vendor/circl/LICENSE

section "Rust dependency inventory and license texts"
python3 - "$OUT" <<'PY'
from pathlib import Path
import json
import os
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

SKIP_DIRS = {"target", ".git", "node_modules"}
PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE")

def license_files(root: Path):
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS]
        for name in filenames:
            if name.upper().startswith(PREFIXES):
                found.append(Path(dirpath) / name)
    return sorted(found)

RISKY = ("GPL", "MPL", "BUSL", "SSPL", "BUSINESS SOURCE")

rabe_seen = False
with out.open("a", encoding="utf-8") as stream:
    for package in sorted(packages.values(), key=lambda item: (item["name"].lower(), item["version"])):
        source = Path(package["manifest_path"]).parent
        expression = package.get("license") or "NO SPDX EXPRESSION DECLARED"
        upper_expression = expression.upper()
        if "NO SPDX" in upper_expression or any(token in upper_expression for token in RISKY):
            print(f"REVIEW: {package['name']} {package['version']} [{expression}]", file=sys.stderr)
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

with out.open("a", encoding="utf-8") as stream:
    stream.write("\n================================================================\n")
    stream.write("Go dependency inventory and license texts\n")
    stream.write("================================================================\n")
    go_modules = {}
    environments = (
        {},
        {"GOOS": "js", "GOARCH": "wasm", "CGO_ENABLED": "0"},
    )
    for module_dir in (Path("bindings/ffi/circl"),):
        for overrides in environments:
            env = os.environ.copy()
            env.update(overrides)
            raw = subprocess.check_output(
                ["go", "list", "-buildvcs=false", "-deps", "-json", "."],
                cwd=module_dir,
                env=env,
                text=True,
                encoding="utf-8",
            )
            decoder = json.JSONDecoder()
            remaining = raw
            while remaining.strip():
                package, offset = decoder.raw_decode(remaining.lstrip())
                remaining = remaining.lstrip()[offset:]
                module = package.get("Module")
                if not module or module.get("Main"):
                    continue
                resolved = module.get("Replace", module)
                source_text = resolved.get("Dir")
                key = (module["Path"], module.get("Version") or "local", source_text or "")
                go_modules[key] = (module, resolved)

    for key in sorted(go_modules):
        module, resolved = go_modules[key]
        source_text = resolved.get("Dir")
        version = module.get("Version") or "local"
        if not source_text:
            raise SystemExit(f"Go dependency has no resolved source directory: {module['Path']} {version}")
        source = Path(source_text)
        files = license_files(source)
        if not files:
            raise SystemExit(f"No license or notice file found for Go dependency {module['Path']} {version}")
        stream.write(f"\n--- {module['Path']} {version} ---\n")
        for file in files:
            try:
                display = file.relative_to(source)
            except ValueError:
                display = Path(file.name)
            stream.write(f"\n(file: {display.as_posix()})\n\n")
            stream.write(file.read_text(encoding="utf-8", errors="replace"))
            stream.write("\n")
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
