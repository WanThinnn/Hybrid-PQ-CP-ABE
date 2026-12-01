#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Generate THIRD_PARTY_LICENSES.txt from vendored, Rust, and Go dependencies.
# Run from the repository root:
#   bash scripts/gen-third-party-licenses.sh                 # all source outputs
#   bash scripts/gen-third-party-licenses.sh --all           # same as above
#   bash scripts/gen-third-party-licenses.sh output_file [--include-vault]
#
# Exit code 1 means a required vendor or resolved dependency license is missing.
# Release CI intentionally treats that as a hard failure.
set -euo pipefail

ALL=0
INCLUDE_VAULT=0
REQUESTED=""
if [ "$#" -eq 0 ]; then ALL=1; fi
for arg in "$@"; do
  case "$arg" in
    --all) ALL=1 ;;
    --include-vault) INCLUDE_VAULT=1 ;;
    --help|-h)
      echo "Usage: $0 [--all | output_file [--include-vault]]"
      echo "No arguments: generate a consolidated SDK/Vault inventory in root, bindings and Vault."
      exit 0 ;;
    --*) echo "Unknown option: $arg" >&2; exit 2 ;;
    *) if [ -n "$REQUESTED" ]; then echo "Only one output file is supported." >&2; exit 2; fi
       REQUESTED="$arg" ;;
  esac
done
if [ "$ALL" -eq 1 ] && [ -n "$REQUESTED" ]; then
  echo "--all cannot be combined with an output file." >&2; exit 2
fi
if [ "$ALL" -eq 1 ]; then INCLUDE_VAULT=1; fi
REQUESTED="${REQUESTED:-THIRD_PARTY_LICENSES.txt}"
# Resolve custom destinations before entering the repository. Git Bash supports
# native Windows paths supplied by the Python packager through cygpath.
if command -v cygpath >/dev/null 2>&1; then REQUESTED="$(cygpath -u "$REQUESTED")"; fi
case "$REQUESTED" in /*) ;; *) REQUESTED="$PWD/$REQUESTED" ;; esac
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1
cd "$ROOT" || exit 1
if [ "$ALL" -eq 1 ]; then REQUESTED="$ROOT/THIRD_PARTY_LICENSES.txt"; fi
mkdir -p -- "$(dirname -- "$REQUESTED")" || exit 1
# Never replace a previously validated inventory with incomplete generation.
OUT="$(mktemp "$(dirname -- "$REQUESTED")/.third-party-licenses.XXXXXX")" || exit 1
COPY_TEMP=""
trap 'rm -f -- "$OUT"; if [ -n "$COPY_TEMP" ]; then rm -f -- "$COPY_TEMP"; fi' EXIT
MISSING=0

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
  if [ -s "$file" ]; then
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
if python3 - "$OUT" "$INCLUDE_VAULT" <<'PY'
from pathlib import Path
import json
import os
import subprocess
import sys
from scripts.license_metadata import rust_license_files

out = Path(sys.argv[1])
include_vault = sys.argv[2] == "1"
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
        files = rust_license_files(package, Path.cwd())
        for file in sorted(set(files)):
            label = "SDK root LICENSE" if file == Path("LICENSE").resolve() else file.name
            stream.write(f"\n(file: {label})\n\n")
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
    graphs = [(Path("bindings/ffi/circl"), ".", environments)]
    if include_vault:
        # Vault has no Go files at its module root and is released for Linux.
        graphs.append((Path("plugins/vault/vault-plugin-abe"), "./cmd/vault-plugin-abe",
                       ({"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "1"},)))
    for module_dir, pattern, graph_environments in graphs:
        if not (module_dir / "go.mod").is_file():
            raise SystemExit(f"Missing Go manifest: {module_dir / 'go.mod'}")
        for overrides in graph_environments:
            env = os.environ.copy()
            env.update(overrides)
            raw = subprocess.check_output(
                ["go", "list", "-mod=readonly", "-buildvcs=false", "-deps", "-json", pattern],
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
        files = [file for file in license_files(source) if file.stat().st_size]
        if not any(file.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "UNLICENSE")) for file in files):
            raise SystemExit(f"No nonempty license text found for Go dependency {module['Path']} {version}")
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

    runtime_roots = set()
    for module_dir, _, _ in graphs:
        # Query inside each module: automatic Go toolchain selection may differ
        # from the system Go installation used at the repository root.
        goroot = Path(subprocess.check_output(["go", "env", "GOROOT"], cwd=module_dir,
                                             text=True, encoding="utf-8").strip())
        if goroot in runtime_roots:
            continue
        runtime_roots.add(goroot)
        stream.write(f"\n--- Go runtime / standard library ({module_dir.as_posix()}) ---\n")
        for name in ("LICENSE", "PATENTS"):
            file = goroot / name
            if not file.is_file() or not file.stat().st_size:
                raise SystemExit(f"Missing Go runtime notice: {file}")
            stream.write(f"\n(file: {name})\n\n")
            stream.write(file.read_text(encoding="utf-8"))
            stream.write("\n")
PY
then PY_STATUS=0; else PY_STATUS=$?; fi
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

This is a consolidated source dependency inventory. A component may use only
a subset of these dependencies. Artifact-specific license trees and toolchain
notices are additionally included by the release packaging process.
EOF

if [ "$MISSING" -ne 0 ]; then
  echo "License generation failed; existing output files were preserved." >&2
  exit 1
fi
chmod 644 "$OUT"

if [ "$ALL" -eq 1 ]; then
  # A shared source inventory is a superset, not a claim that every component
  # links every dependency. Release packaging still ships artifact-specific
  # license trees, including mandatory Emscripten notices for WASM/npm.
  TARGETS=(
    "$ROOT" "$ROOT/bindings/python" "$ROOT/bindings/wasm" "$ROOT/bindings/npm"
    "$ROOT/bindings/ffi" "$ROOT/bindings/ffi/rabe" "$ROOT/bindings/ffi/covercrypt"
    "$ROOT/bindings/ffi/pqc-underskrift" "$ROOT/bindings/ffi/circl" "$ROOT/plugins/vault"
  )
  for directory in "${TARGETS[@]}"; do
    if [ ! -d "$directory" ]; then echo "Missing source output directory: $directory" >&2; exit 1; fi
  done
  for directory in "${TARGETS[@]}"; do
    COPY_TEMP="$(mktemp "$directory/.third-party-licenses.XXXXXX")" || exit 1
    cp -- "$OUT" "$COPY_TEMP" || exit 1
    chmod 644 "$COPY_TEMP" || exit 1
    mv -f -- "$COPY_TEMP" "$directory/THIRD_PARTY_LICENSES.txt" || exit 1
    COPY_TEMP=""
    echo "Generated $directory/THIRD_PARTY_LICENSES.txt"
  done
else
  mv -f -- "$OUT" "$REQUESTED" || exit 1
  echo "Generated $REQUESTED"
fi
