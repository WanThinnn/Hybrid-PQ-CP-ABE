#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Package release outputs and verify the extracted runtimes."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform as host_platform
import re
import shutil
import subprocess
import tempfile
import zipfile
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bindings/python"))
from pq_cp_abe_agent_kit import stage_kit

_LICENSE_SPEC = importlib.util.spec_from_file_location(
    "release_license_metadata", Path(__file__).with_name("license_metadata.py"))
_LICENSE_MODULE = importlib.util.module_from_spec(_LICENSE_SPEC)
_LICENSE_SPEC.loader.exec_module(_LICENSE_MODULE)
rust_license_files = _LICENSE_MODULE.rust_license_files


LIBRARY = "libhybrid-pq-cp-abe"
TARGETS = (("linux", "x86_64"), ("windows", "x86_64"),
           ("macos", "x86_64"), ("macos", "arm64"))
VAULT_TARGETS = (("linux", "x86_64"),)
PUBLIC_HEADERS = (
    "hybrid-pq-cp-abe.h", "version.h", "api.h", "cpabe-scheme.h", "crypto-params.h",
    "aes-gcm.h", "ml-dsa.h", "ml-kem.h", "composite-signature.h", "user-profile.h",
    "pdf-signature.h", "document-signature.h",
)
WASM_FILES = ("loader.mjs", "api.mjs", "loader.d.mts", "hybrid-pq-cp-abe.mjs", "hybrid-pq-cp-abe.wasm",
              "circl_ffi.wasm", "tkn20.wasm", "wasm_exec.js", f"{LIBRARY}.a",
              "api/legacy.mjs", "api/functional.mjs", "signatures/index.mjs", "signatures/formats.mjs", "user_profile/index.mjs", "user_profile/native-profile.mjs", "runtime/native.mjs", "runtime/buffers.mjs",
              "models/enums.mjs", "utils/errors.mjs", "utils/validation.mjs", "utils/encoding.mjs",
              "pq_cp_abe.mjs", "abe/index.mjs", "abe/base.mjs", "abe/ac17.mjs", "abe/tkn20.mjs", "abe/covercrypt.mjs",
              "primitives/index.mjs", "primitives/aes_gcm.mjs", "primitives/ml_dsa.mjs", "primitives/ml_kem.mjs",
              "runtime/primitive.mjs", "runtime/limits.mjs")


def version_string(value):
    value = value.removeprefix("v")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value):
        raise ValueError(f"Unsafe or empty release version: {value!r}")
    return value


def archive_name(target, arch, version):
    label = "win" if target == "windows" else target
    return f"{LIBRARY}_{label}_{arch}_v{version_string(version)}"


def vault_archive_name(arch, version):
    if ("linux", arch) not in VAULT_TARGETS:
        raise ValueError(f"Unsupported Vault release architecture: {arch}")
    return f"vault-plugin-abe_linux_{arch}_v{version_string(version)}"


def wasm_archive_name(version):
    return f"{LIBRARY}_wasm_v{version_string(version)}"


def require_file(path):
    if not path.is_file() or path.stat().st_size == 0:
        raise FileNotFoundError(f"Missing or empty release input: {path}")
    with path.open("rb") as source:
        if source.read(43).startswith(b"version https://git-lfs.github.com/spec/v1"):
            raise ValueError(f"LFS pointer is not a built binary: {path}")
    return path


def required_outputs(target):
    if target == "windows":
        core = [f"{LIBRARY}.lib", f"{LIBRARY}.dll", f"{LIBRARY}_dll.lib", "pq-cp-abe.exe"]
        # The SDK archives already bundle their native static dependencies.
        # Windows CIRCL is a Go DLL, including for static-core consumers.
        deps = ["circl/libcircl_ffi.lib", "circl/libcircl_ffi.dll"]
    else:
        extension = "dylib" if target == "macos" else "so"
        core = [f"{LIBRARY}.a", f"{LIBRARY}.{extension}", "pq-cp-abe"]
        deps = []
    return core, deps


def license_files(source, destination):
    """Retain original license/notices without assigning new third-party terms."""
    copied = []
    for directory, folders, names in os.walk(source):
        folders[:] = [name for name in folders if name not in {".git", "target", "node_modules"}]
        for name in names:
            if name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "UPSTREAM")):
                item = Path(directory) / name
                output = destination / item.relative_to(source)
                output.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, output)
                copied.append(output)
    return copied


def generate_third_party_licenses(root, package, include_vault=False):
    bash = shutil.which("bash")
    if bash is None:
        raise RuntimeError("bash is required to generate THIRD_PARTY_LICENSES.txt")
    output = package / "THIRD_PARTY_LICENSES.txt"
    command = [bash, str(root / "scripts/gen-third-party-licenses.sh"), str(output)]
    if include_vault:
        command.append("--include-vault")
    subprocess.run(
        command,
        cwd=root,
        check=True,
    )
    return output


def go_dependency_modules(directory, include_wasm=False):
    modules = {}
    environments = [{}]
    if include_wasm:
        environments.append({"GOOS": "js", "GOARCH": "wasm", "CGO_ENABLED": "0"})
    for overrides in environments:
        env = os.environ.copy()
        env.update(overrides)
        raw = subprocess.check_output(
            ["go", "list", "-buildvcs=false", "-deps", "-json",
             "./cmd/vault-plugin-abe" if directory.name == "vault-plugin-abe" else "."], cwd=directory, env=env,
            text=True, encoding="utf-8")
        decoder = json.JSONDecoder()
        remaining = raw
        while remaining.strip():
            dependency, offset = decoder.raw_decode(remaining.lstrip())
            remaining = remaining.lstrip()[offset:]
            module = dependency.get("Module")
            if not module or module.get("Main"):
                continue
            resolved = module.get("Replace", module)
            key = (module["Path"], module.get("Version") or "local", resolved.get("Dir") or "")
            modules[key] = (module, resolved)
    return [modules[key] for key in sorted(modules)]


def collect_notices(root, package, include_vault=False):
    license_files(root / "vendor", package / "vendor")
    cargo = ["cargo"]
    fingerprint = root / "build/deps/windows/lib/rabe/.fingerprint"
    if os.name == "nt" and fingerprint.is_file():
        recorded = re.search(r"^rust_toolchain=(.+)$", fingerprint.read_text(), re.MULTILINE)
        if recorded:
            cargo.append("+" + recorded[1].strip())
    packages = {}
    for manifest in (
        "bindings/ffi/rabe/Cargo.toml",
        "bindings/ffi/covercrypt/Cargo.toml",
        "bindings/ffi/pqc-underskrift/Cargo.toml",
    ):
        metadata = json.loads(subprocess.check_output(cargo + [
            "metadata", "--format-version", "1", "--locked", "--manifest-path",
            str(root / manifest)], cwd=root, text=True, encoding="utf-8"))
        for dependency in metadata["packages"]:
            packages[dependency["id"]] = dependency
    inventory = []
    for dependency in packages.values():
        source = Path(dependency["manifest_path"]).parent
        destination = package / "licenses/rust" / f"{dependency['name']}-{dependency['version']}"
        for license in rust_license_files(dependency, root):
            try:
                relative = license.relative_to(source.resolve())
            except ValueError:
                relative = Path("SDK-LICENSE") if license == (root / "LICENSE").resolve() else Path("external") / license.name
            output = destination / relative
            output.parent.mkdir(parents=True, exist_ok=True)
            if output.exists() and output.read_bytes() != license.read_bytes():
                raise RuntimeError(f"Conflicting Rust license destination: {output}")
            shutil.copy2(license, output)
        inventory.append({"ecosystem": "rust", "name": dependency["name"],
                          "version": dependency["version"], "license": dependency.get("license")})
    go_sources = [(root / "bindings/ffi/circl", True)]
    if include_vault:
        go_sources.append((root / "plugins/vault/vault-plugin-abe", False))
    seen_go = set()
    for directory, include_wasm_graph in go_sources:
        for module, resolved in go_dependency_modules(directory, include_wasm=include_wasm_graph):
            source = resolved.get("Dir")
            version = resolved.get("Version") or module.get("Version") or "local"
            if not source:
                raise RuntimeError(f"Go dependency has no resolved source directory: {module['Path']} {version}")
            copied = license_files(Path(source), package / "licenses/go" / module["Path"] / version)
            if not copied:
                raise RuntimeError(f"No license or notice file found for Go dependency {module['Path']} {version}")
            key = (module["Path"], module.get("Version"))
            if key not in seen_go:
                inventory.append({"ecosystem": "go", "name": module["Path"], "version": module.get("Version")})
                seen_go.add(key)
    (package / "licenses").mkdir(exist_ok=True)
    (package / "licenses/dependencies.json").write_text(
        json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    generate_third_party_licenses(root, package, include_vault=include_vault)


def copy_project_files(root, package, names):
    for name in names:
        source = root / name
        if name == "VERSION":
            source = root / os.environ.get("VERSION_FILE", "VERSION")
        if name == "NOTICE" and not source.is_file():
            source = root / "NOTICE.md"
        shutil.copy2(require_file(source), package / name)


def stage_public_headers(root, destination):
    destination.mkdir(parents=True, exist_ok=True)
    for name in PUBLIC_HEADERS:
        shutil.copy2(require_file(root / "include/hybrid_pq_cp_abe" / name), destination / name)


def stage_package(root, package, target):
    require_file(root / 'include/hybrid_pq_cp_abe/version.h')
    core, dependencies = required_outputs(target)
    build = root / "build/artifacts" / target
    deps = root / "build/deps" / target
    for name in core:
        require_file(build / name)
    for name in dependencies:
        require_file(deps / "lib" / name)
    package.mkdir(parents=True)
    stage_public_headers(root, package / "include/hybrid_pq_cp_abe")
    (package / "lib").mkdir()
    (package / "bin").mkdir()
    for name in core:
        folder = "bin" if name in {"pq-cp-abe", "pq-cp-abe.exe"} else "lib"
        shutil.copy2(build / name, package / folder / name)
    if target == "windows":
        shutil.copy2(deps / "lib/circl/libcircl_ffi.lib", package / "lib/libcircl_ffi.lib")
        for folder in ("lib", "bin"):
            shutil.copy2(deps / "lib/circl/libcircl_ffi.dll", package / folder)
    copy_project_files(root, package, ("LICENSE", "NOTICE", "README.md", "VERSION"))
    stage_kit(root / "agent-kit", package / "agent-kit", (package / "VERSION").read_text(encoding="utf-8").strip())
    (package / "PACKAGE.md").write_text(
        "# Native library package\n\n"
        "Public SDK headers are in include/hybrid_pq_cp_abe/. Add include/ to your compiler's include paths. Vendor and internal helper headers are not distributed.\n"
        "The native SDK static/shared libraries are in lib/ and the CLI in bin/. Individual vendor libraries are not distributed.\n"
        "The agent-kit/ directory contains version-matched AI coding assistant usage skills; see agent-kit/README.md for project-local installation.\n"
        "Third-party notices are retained under vendor/ and licenses/, with a consolidated THIRD_PARTY_LICENSES.txt at the package root. Missing license metadata is never relicensed.\n"
        "On Windows, link libhybrid-pq-cp-abe_dll.lib for the DLL, or libhybrid-pq-cp-abe.lib plus libcircl_ffi.lib for the static core. Both require libcircl_ffi.dll beside the consuming executable. The MSVC runtime is required.\n"
        "On Linux/macOS, static consumers also link the platform system libraries shown in the repository Makefile; shared consumers configure their library search path.\n",
        encoding="utf-8")


def stage_vault_package(root, package, version_file=None):
    artifacts = root / "build/artifacts/linux/vault"
    files = [require_file(artifacts / name) for name in ("vault-plugin-abe", f"{LIBRARY}.so")]
    require_file(root / "plugins/vault/docs/licensing.md")
    go_manifest = require_file(root / "plugins/vault/vault-plugin-abe/go.mod")
    package.mkdir(parents=True)
    for source in files:
        shutil.copy2(source, package / source.name)
    copy_project_files(root, package, ("LICENSE", "NOTICE", "VERSION"))
    if version_file is not None:
        shutil.copy2(require_file(version_file), package / "VERSION")
    for name in ("README.md",):
        shutil.copy2(require_file(root / "plugins/vault" / name), package / name)
    shutil.copytree(root / "plugins/vault/docs", package / "docs")
    (package / "licenses/vault").mkdir(parents=True)
    shutil.copy2(go_manifest, package / "licenses/vault/go.mod")
    (package / "config").mkdir()
    shutil.copy2(require_file(root / "scripts/covercrypt-demo.json"), package / "config/covercrypt-demo.json")
    (package / "PACKAGE.md").write_text(
        "# Vault plugin for Linux\n\n"
        "Keep vault-plugin-abe and libhybrid-pq-cp-abe.so together in Vault's plugin_directory.\n"
        "Register the executable's SHA-256 in the Vault plugin catalog.\n"
        "Initialize with vault write abe/setup scheme=covercrypt config_json=@config/covercrypt-demo.json mode=hybridized create_only=true.\n"
        "Read docs/authority.md for compact public keys, recovery, storage compatibility and rollback.\n"
        "JSON is sent by the client and stored per mount; no server-side configuration file is required.\n"
        "Add dimensions through abe/add_dimension dimension_json=@dimension.json; retain the returned updated public key.\n"
        "This is a native Linux package; match the CPU architecture and use a compatible glibc.\n"
        "Third-party notices are included under vendor/ and licenses/, with THIRD_PARTY_LICENSES.txt at the package root.\n"
        "Read docs/licensing.md for the license map, MPL corresponding-source download links, and CoverCrypt production-use conditions.\n"
        "The plugin Go manifest is included at licenses/vault/go.mod.\n", encoding="utf-8")


def stage_emscripten_notices(package):
    emxx = shutil.which("em++")
    if emxx is None:
        raise RuntimeError("em++ is required to package Emscripten runtime notices")
    emscripten = Path(emxx).resolve().parent
    notices = {
        "LICENSE": "LICENSE",
        "system/lib/libc/musl/COPYRIGHT": "musl/COPYRIGHT",
        "system/lib/libcxx/LICENSE.TXT": "libcxx/LICENSE.TXT",
        "system/lib/libcxxabi/LICENSE.TXT": "libcxxabi/LICENSE.TXT",
    }
    destination = package / "licenses/emscripten"
    for source_name, output_name in notices.items():
        source = require_file(emscripten / source_name)
        output = destination / output_name
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, output)


def stage_wasm_package(root, package):
    runtime = package / "lib/wasm"
    runtime.mkdir(parents=True)
    for name in WASM_FILES:
        (package / "lib/wasm" / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(require_file(root / "lib/wasm" / name), runtime / name)
    headers = package / "include/hybrid_pq_cp_abe"
    require_file(root / "include/hybrid_pq_cp_abe/version.h")
    stage_public_headers(root, headers)
    copy_project_files(root, package, ("LICENSE", "NOTICE", "VERSION"))
    stage_kit(root / "agent-kit", package / "agent-kit", (package / "VERSION").read_text(encoding="utf-8").strip())
    shutil.copy2(require_file(root / "bindings/wasm/README.md"), package / "README.md")
    goroot = subprocess.check_output(["go", "env", "GOROOT"], cwd=root / "bindings/ffi/circl",
                                     text=True, encoding="utf-8").strip()
    go_notices = package / "licenses/go-runtime"
    go_notices.mkdir(parents=True)
    for name in ("LICENSE", "PATENTS"):
        shutil.copy2(require_file(Path(goroot) / name), go_notices / name)
    stage_emscripten_notices(package)


def verify_wasm_runtime(root, archive, version):
    with tempfile.TemporaryDirectory(prefix="verify-wasm-", dir=archive.parent) as directory:
        with zipfile.ZipFile(archive) as zipped:
            zipped.extractall(directory)
        package = Path(directory) / archive.stem
        loader = (package / "lib/wasm/loader.mjs").resolve()
        subprocess.run([sys.executable, str(root / "scripts/wasm-hardening.py"),
                        "--directory", str(package / "lib/wasm"),
                        "--report", str(root / "build/reports/security/wasm-package-hardening.json")], check=True)
        subprocess.run(["node", str(root / "tests/wasm/runtime-exports.mjs"), str(loader), version],
                       cwd=package, check=True)
        subprocess.run(["node", str(root / "tests/wasm/resource-limits.mjs"), str(loader)],
                       cwd=package, check=True)
        subprocess.run(["node", str(root / "tests/wasm/modern-api.mjs"), str(loader)],
                       cwd=package, check=True)
        subprocess.run(["node", str(root / "tests/wasm/oop.mjs"), str(loader)],
                       cwd=package, check=True)
        subprocess.run(["node", str(root / "tests/wasm/signatures.mjs"), str(loader)],
                       cwd=package, check=True)
        subprocess.run(["node", str(root / "tests/wasm/key-formats.mjs"), str(loader)],
                       cwd=package, check=True)
        subprocess.run(["node", str(root / "tests/wasm/openssl-interop.mjs"), str(loader)],
                       cwd=package, check=True)
        subprocess.run(["node", str(root / "tests/wasm/offline-pki.mjs"), str(loader)],
                       cwd=package, check=True)
        subprocess.run(["node", str(root / "tests/wasm/document-facade.mjs"), str(loader)],
                         cwd=package, check=True)
        subprocess.run(["node", str(root / "tests/wasm/user-keys.mjs"), str(loader)],
                         cwd=package, check=True)


def verify_vault_runtime(root, archive):
    # Loading the extracted package in a service container proves that no
    # workspace library path or unshipped dependency is needed at runtime.
    with tempfile.TemporaryDirectory(prefix="verify-vault-", dir=archive.parent) as directory:
        with zipfile.ZipFile(archive) as zipped:
            zipped.extractall(directory)
        package = Path(directory) / archive.stem
        (package / "vault-plugin-abe").chmod(0o755)
        subprocess.run([sys.executable, str(root / "scripts/check-elf-hardening.py"),
                        "--executable", str(package / "vault-plugin-abe"),
                        "--library", str(package / f"{LIBRARY}.so"),
                        "--report", str(root / "build/reports/security/vault-package-hardening.json")], check=True)
        subprocess.run([os.sys.executable, str(root / "plugins/vault/tests/test_vault.py"),
                        "--docker", "--raft", "--artifact-dir", str(package.resolve())], cwd=root, check=True)


def verify_runtime(archive, target):
    with tempfile.TemporaryDirectory(prefix="verify-", dir=archive.parent) as directory:
        with zipfile.ZipFile(archive) as zipped:
            zipped.extractall(directory)
        package = Path(directory) / archive.stem
        executable = package / "bin" / ("pq-cp-abe.exe" if target == "windows" else "pq-cp-abe")
        if target != "windows":
            executable.chmod(0o755)
            if target == "linux":
                root = Path(__file__).resolve().parents[1]
                subprocess.run([sys.executable, str(root / "scripts/check-elf-hardening.py"),
                                "--executable", str(executable),
                                "--library", str(package / "lib" / f"{LIBRARY}.so"),
                                "--report", str(root / "build/reports/security/linux-package-hardening.json")], check=True)
        else:
            root = Path(__file__).resolve().parents[1]
            checks = [sys.executable, str(root / 'scripts/check-windows-hardening.py'), '--inspect-only',
                      '--core', str(package / 'lib/libhybrid-pq-cp-abe.dll'), '--cli', str(executable),
                      '--circl', str(package / 'lib/libcircl_ffi.dll'),
                      '--report', str(root / 'build/reports/security/windows-package-hardening.json')]
            if os.environ.get('WINDOWS_CET') == '1': checks.append('--require-cet')
            subprocess.run(checks, check=True)
        subprocess.run([str(executable.resolve()), "version"], cwd=package, check=True)
        extension = {"windows": "dll", "linux": "so", "macos": "dylib"}[target]
        library_path = (package / "lib" / f"{LIBRARY}.{extension}").resolve()
        # Load in a subprocess so Windows releases DLL file handles before cleanup.
        subprocess.run([os.sys.executable, "-c",
            "import ctypes,os,sys; "
            "directory=os.add_dll_directory(os.path.dirname(sys.argv[1])) if os.name=='nt' else None; "
            "lib=ctypes.CDLL(sys.argv[1]); lib.getVersion.restype=ctypes.c_char_p; "
            "assert lib.getVersion(); print('Packaged shared library:',lib.getVersion().decode())",
            str(library_path)], cwd=package, check=True)


def write_archive(package, archive):
    # Cargo/Go packages may carry reproducible Unix-epoch timestamps, which ZIP
    # cannot represent. Clamp those timestamps without altering file contents.
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, strict_timestamps=False) as zipped:
        for item in sorted(package.rglob("*")):
            if item.is_file():
                zipped.write(item, item.relative_to(package.parent))


def prepare_shared_libraries(package, target):
    if target == "macos":
        # Remove install names pointing into temporary CMake staging folders.
        for library in (package / "lib").rglob("*.dylib"):
            subprocess.run(["install_name_tool", "-id", f"@rpath/{library.name}", str(library)], check=True)
            subprocess.run(["codesign", "--force", "--sign", "-", str(library)], check=True)
        # Intel CLI binaries are not necessarily signed by the linker. Sign the
        # final staged file explicitly, just as for the patched dylibs.
        subprocess.run(["codesign", "--force", "--sign", "-", str(package / "bin/pq-cp-abe")], check=True)


def verify_macos_deployment_target(package, arch, deployment_target):
    expected = tuple(int(part) for part in deployment_target.split("."))
    expected += (0,) * (3 - len(expected))
    cli = package / "bin/pq-cp-abe"
    library = package / "lib" / f"{LIBRARY}.dylib"
    for binary in (cli, *sorted((package / "lib").rglob("*.dylib"))):
        slices = subprocess.check_output(["lipo", "-archs", str(binary)], text=True).split()
        if slices != [arch]:
            raise ValueError(f"{binary.name}: expected {arch}, got {slices}")
        info = subprocess.check_output(["xcrun", "vtool", "-show-build", str(binary)], text=True)
        match = re.search(r"^\s*(?:minos|version)\s+(\d+)\.(\d+)(?:\.(\d+))?\s*$", info, re.M)
        if not match:
            raise ValueError(f"{binary.name}: missing Mach-O deployment target")
        actual = tuple(int(part or 0) for part in match.groups())
        if actual > expected or (binary in (cli, library) and actual != expected):
            raise ValueError(f"{binary.name}: unexpected deployment target {match[0].strip()} (target {deployment_target})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=("windows", "linux", "macos"))
    parser.add_argument("--arch", choices=("x86_64", "arm64"))
    parser.add_argument("--version")
    parser.add_argument("--verify-assets", type=Path)
    kind = parser.add_mutually_exclusive_group()
    kind.add_argument("--vault", action="store_true", help="Package the Linux Vault plugin instead of the native SDK")
    kind.add_argument("--wasm", action="store_true", help="Package the WebAssembly SDK")
    parser.add_argument("--include-vault", action="store_true", help="Require Vault as well when verifying release assets")
    parser.add_argument("--include-wasm", action="store_true", help="Require WASM as well when verifying release assets")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    version = args.version or (os.environ.get("GITHUB_REF_NAME") if os.environ.get("GITHUB_REF_TYPE") == "tag"
                               else "dev-" + os.environ.get("GITHUB_SHA", "local")[:8])
    version = version_string(version)
    if args.verify_assets:
        expected = {archive_name(target, arch, version) + ".zip" for target, arch in TARGETS}
        if args.include_vault:
            expected.update(vault_archive_name(arch, version) + ".zip" for _, arch in VAULT_TARGETS)
        if args.include_wasm:
            expected.add(wasm_archive_name(version) + ".zip")
        actual = {path.name for path in args.verify_assets.glob("*.zip")}
        if actual != expected:
            raise ValueError(f"Release assets mismatch: missing={expected - actual}, unexpected={actual - expected}")
        return
    if args.wasm:
        if args.platform or args.arch:
            parser.error("--wasm does not take --platform or --arch")
        library_version = version_string((root / os.environ.get("VERSION_FILE", "VERSION")).read_text(encoding="utf-8").strip())
        if os.environ.get("GITHUB_REF_TYPE") == "tag" and version != library_version:
            raise ValueError(f"Release version {version} does not match VERSION ({library_version})")
        output = root / "build/release"
        output.mkdir(parents=True, exist_ok=True)
        name = wasm_archive_name(version)
        with tempfile.TemporaryDirectory(prefix="stage-wasm-", dir=output) as directory:
            package = Path(directory) / name
            stage_wasm_package(root, package)
            collect_notices(root, package)
            archive = Path(directory) / (name + ".zip")
            write_archive(package, archive)
            verify_wasm_runtime(root, archive, library_version)
            archive.replace(output / archive.name)
        print(f"Verified release archive: {output / (name + '.zip')}")
        return
    targets = VAULT_TARGETS if args.vault else TARGETS
    if (args.platform, args.arch) not in targets:
        parser.error("Specify a supported --platform and --arch")
    arch = {"AMD64": "x86_64", "aarch64": "arm64"}.get(host_platform.machine(), host_platform.machine())
    system = {"Windows": "windows", "Linux": "linux", "Darwin": "macos"}.get(host_platform.system())
    if (system, arch) != (args.platform, args.arch):
        raise ValueError(f"Native runner mismatch: {(system, arch)} != {(args.platform, args.arch)}")
    output = root / "build/release"
    output.mkdir(parents=True, exist_ok=True)
    name = vault_archive_name(args.arch, version) if args.vault else archive_name(args.platform, args.arch, version)
    with tempfile.TemporaryDirectory(prefix="stage-", dir=output) as directory:
        package = Path(directory) / name
        if args.vault:
            version_file = root / os.environ.get("VERSION_FILE", "VERSION")
            selected_version = version_string(version_file.read_text(encoding="utf-8").strip())
            if version != selected_version:
                raise ValueError(f"Vault archive version {version} differs from {version_file} ({selected_version})")
            stage_vault_package(root, package, version_file=version_file)
        else:
            stage_package(root, package, args.platform)
            prepare_shared_libraries(package, args.platform)
            deployment_target = os.environ.get("MACOSX_DEPLOYMENT_TARGET")
            if args.platform == "macos" and deployment_target:
                verify_macos_deployment_target(package, args.arch, deployment_target)
        collect_notices(root, package, include_vault=args.vault)
        archive = output / (name + ".zip")
        write_archive(package, archive)
    if args.vault:
        verify_vault_runtime(root, archive)
    else:
        if args.platform == "macos":
            subprocess.run([sys.executable, str(root / "scripts/macos-hardening.py"), "verify",
                            "--archive", str(archive), "--arch", args.arch,
                            "--deployment-target", os.environ.get("MACOSX_DEPLOYMENT_TARGET", "12.0"),
                            "--exports-file", str(root / "build/artifacts/macos/exports.txt"),
                            "--report", str(root / f"build/reports/security/macos-{args.arch}-hardening.json")], check=True)
        verify_runtime(archive, args.platform)
    print(f"Verified release archive: {archive}")


if __name__ == "__main__":
    main()
