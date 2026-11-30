#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate a CycloneDX SBOM for a set of release ZIP assets."""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4
import zipfile


KNOWN_VENDOR_LICENSES = {
    "rabe": "MIT",
    "rabe": "MIT",
    "circl": "BSD-3-Clause",
    "liboqs": "MIT",
    "cover_crypt": "BUSL-1.1",
    "cryptopp": "BSL-1.0",
    "pqc-underskrift": "BSD-2-Clause",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def purl(ecosystem, name, version):
    if not version or version == "local":
        return None
    if ecosystem == "rust":
        return f"pkg:cargo/{quote(name, safe='')}@{quote(version, safe='')}"
    if ecosystem == "go":
        return f"pkg:golang/{quote(name, safe='/')}@{quote(version, safe='')}"
    return None


def read_dependency_inventory(archive: Path):
    with zipfile.ZipFile(archive) as zipped:
        candidates = [
            name for name in zipped.namelist()
            if name.endswith("/licenses/dependencies.json")
        ]
        if len(candidates) != 1:
            raise ValueError(
                f"{archive.name}: expected exactly one licenses/dependencies.json, found {candidates}"
            )
        return json.loads(zipped.read(candidates[0]).decode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    archives = sorted(args.assets.glob("*.zip"))
    if not archives:
        parser.error(f"No ZIP assets found in {args.assets}")

    version = args.version.removeprefix("v")
    components = {}
    for archive in archives:
        for item in read_dependency_inventory(archive):
            key = (item.get("ecosystem"), item.get("name"), item.get("version"))
            if key in components:
                continue
            component = {
                "type": "library",
                "name": item["name"],
                "version": item.get("version") or "unknown",
                "properties": [
                    {"name": "pq-cp-abe:ecosystem", "value": item.get("ecosystem") or "unknown"}
                ],
            }
            expression = item.get("license")
            if expression:
                component["licenses"] = [{"expression": expression}]
            package_url = purl(item.get("ecosystem"), item["name"], item.get("version"))
            if package_url:
                component["purl"] = package_url
            components[key] = component

    upstreams = json.loads(Path("vendor/upstreams.json").read_text(encoding="utf-8"))
    for name, info in upstreams.items():
        key = ("vendor", name, info["commit"])
        component = {
            "type": "library",
            "name": name,
            "version": info["commit"],
            "properties": [
                {"name": "pq-cp-abe:source", "value": info["url"]},
                {"name": "pq-cp-abe:vendored-commit", "value": info["commit"]},
            ],
        }
        expression = KNOWN_VENDOR_LICENSES.get(name)
        if expression:
            component["licenses"] = [{"expression": expression}]
        else:
            component["properties"].append(
                {"name": "pq-cp-abe:license-status", "value": "unresolved"}
            )
        components[key] = component

    artifact_components = []
    for archive in archives:
        artifact_components.append({
            "type": "file",
            "name": archive.name,
            "version": version,
            "hashes": [{"alg": "SHA-256", "content": sha256(archive)}],
        })

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "component": {
                "type": "application",
                "name": "Hybrid-PQ-CP-ABE",
                "version": version,
                "licenses": [{"expression": "Apache-2.0"}],
            },
            "properties": [
                {
                    "name": "pq-cp-abe:license-scope",
                    "value": "Apache-2.0 applies to original project code only; third-party components retain their own terms.",
                }
            ],
        },
        "components": sorted(
            [*components.values(), *artifact_components],
            key=lambda item: (item["type"], item["name"], item.get("version", "")),
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    print(f"Generated CycloneDX SBOM: {args.output}")


if __name__ == "__main__":
    main()
