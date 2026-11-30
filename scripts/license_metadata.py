# SPDX-License-Identifier: Apache-2.0
"""Resolve mandatory Rust license texts for both release collectors."""
import hashlib
import json
import os
from pathlib import Path

LICENSE_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "UNLICENSE")
NOTICE_PREFIXES = LICENSE_PREFIXES + ("NOTICE",)
SKIP_DIRS = {".git", "target", "node_modules"}
SDK_BRIDGES = {
    "bindings/ffi/rabe/Cargo.toml": "hcpabe-rabe-ffi",
    "bindings/ffi/covercrypt/Cargo.toml": "covercrypt-ffi",
    "bindings/ffi/pqc-underskrift/Cargo.toml": "pqc-underskrift-ffi",
}


def reviewed_license_files(package, root):
    """Offline, version/revision/hash-bound sources for incomplete crate archives."""
    catalog = root / "licenses/rust/overrides.json"
    if not catalog.is_file():
        return []
    record = json.loads(catalog.read_text(encoding="utf-8")).get(f"{package['name']}@{package['version']}")
    if not record:
        return []
    source = Path(package["manifest_path"]).resolve().parent
    vcs = source / ".cargo_vcs_info.json"
    if (not (package.get("source") or "").startswith("registry+")
            or package.get("license") != record["license"] or not vcs.is_file()
            or json.loads(vcs.read_text(encoding="utf-8")).get("git", {}).get("sha1") != record["vcs_revision"]):
        raise RuntimeError(f"Rust license source identity mismatch: {package['name']} {package['version']}")
    files = []
    for item in record["files"]:
        parent = source if "crate_path" in item else root / "licenses/rust"
        path = (source / item["crate_path"] if "crate_path" in item else root / item["path"]).resolve()
        if not path.is_relative_to(parent.resolve()) or not path.is_file():
            raise RuntimeError(f"Missing or unsafe reviewed Rust license source: {path}")
        content = path.read_bytes()
        if not content.strip() or hashlib.sha256(content).hexdigest() != item["sha256"]:
            raise RuntimeError(f"Rust license source checksum mismatch: {path}")
        files.append(path)
    if not files:
        raise RuntimeError("Reviewed Rust license source contains no files")
    return files + [catalog]


def rust_license_files(package, root):
    """Fail without actual text; SPDX metadata and NOTICE alone are insufficient.

    Honor Cargo's explicit license_file, including workspace-level paths.
    Only exact SDK-owned manifests/names may fall back to the SDK LICENSE.
    """
    root = Path(root).resolve()
    manifest = Path(package["manifest_path"]).resolve()
    source = manifest.parent
    identity = f"{package['name']} {package['version']}"
    files = set()
    for directory, folders, names in os.walk(source):
        folders[:] = [name for name in folders if name not in SKIP_DIRS]
        for name in names:
            path = Path(directory) / name
            if name.upper().startswith(NOTICE_PREFIXES) and path.is_file() and path.read_bytes().strip():
                files.add(path.resolve())
    explicit = package.get("license_file")
    if explicit:
        declared = (source / explicit).resolve()
        if not declared.is_file() or not declared.read_bytes().strip():
            raise RuntimeError(f"Missing or empty declared license_file for Rust dependency {identity}: {declared}")
        files.add(declared)
    has_text = bool(explicit) or any(path.name.upper().startswith(LICENSE_PREFIXES) for path in files)
    if not has_text:
        reviewed = reviewed_license_files(package, root)
        if reviewed:
            return sorted(files | set(reviewed))
        owned = (package.get("source") is None and package.get("license") == "Apache-2.0"
                 and any(manifest == root / path and package["name"] == name
                         for path, name in SDK_BRIDGES.items()))
        project_license = root / "LICENSE"
        if owned and project_license.is_file() and project_license.read_bytes().strip():
            files.add(project_license)
        else:
            raise RuntimeError(f"No nonempty license text found for Rust dependency {identity}: {source}")
    return sorted(files)
