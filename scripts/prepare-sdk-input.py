#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Download SDK input from a successful SDK build or an existing stable release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {("linux", "x86_64"), ("windows", "x86_64"),
           ("macos", "x86_64"), ("macos", "arm64"), ("wasm", "wasm")}


def selected_version():
    source = os.environ.get("VERSION_FILE", "VERSION")
    if source not in ("VERSION", "VERSION-DEV"):
        raise ValueError("VERSION_FILE must be VERSION or VERSION-DEV")
    if os.environ.get("PUBLISH", "false").lower() == "true" and source != "VERSION":
        raise ValueError("Publishing requires VERSION; VERSION-DEV is for artifacts only")
    version = (ROOT / source).read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", version):
        raise ValueError("Invalid SDK version")
    return source, version


def prepare(platform, arch, destination):
    source, version = selected_version()
    if (platform, arch) not in TARGETS:
        raise ValueError(f"Unsupported SDK target: {platform}/{arch}")
    run_id = os.environ.get("SDK_RUN_ID", "").strip()
    if source == "VERSION-DEV" and not run_id:
        raise ValueError("VERSION-DEV requires sdk_run_id from release.yml (no GitHub Release needed)")
    repository = os.environ["GITHUB_REPOSITORY"]
    label = "win" if platform == "windows" else platform
    suffix = "wasm" if platform == "wasm" else f"{label}_{arch}"
    archive_name = f"libhybrid-pq-cp-abe_{suffix}_v{version}.zip"
    # Use a fresh directory so a missing artifact cannot reuse an older ZIP.
    destination.mkdir(parents=True, exist_ok=False)
    if run_id:
        if not re.fullmatch(r"[1-9][0-9]*", run_id):
            raise ValueError("sdk_run_id must be a numeric GitHub Actions run ID")
        metadata = json.loads(subprocess.check_output(
            ["gh", "api", f"repos/{repository}/actions/runs/{run_id}"], text=True))
        if (metadata["path"] != ".github/workflows/release.yml"
                or metadata["status"] != "completed" or metadata["conclusion"] != "success"
                or metadata["event"] not in ("workflow_dispatch", "push", "release")):
            raise ValueError("SDK input must come from a successful release.yml run")
        if metadata["head_sha"] != os.environ["GITHUB_SHA"]:
            raise ValueError("SDK run commit differs from this checkout; select the same source ref")
        artifact = "release-wasm" if platform == "wasm" else f"release-{platform}-{arch}"
        available = subprocess.check_output([
            "gh", "api", "--paginate", f"repos/{repository}/actions/runs/{run_id}/artifacts",
            "--jq", ".artifacts[] | select(.expired == false) | .name"], text=True).splitlines()
        if f"{artifact}-v{version}" in available:
            artifact = f"{artifact}-v{version}"
        elif artifact not in available:
            raise ValueError(f"SDK run has no available artifact {artifact}-v{version}")
        subprocess.run(["gh", "run", "download", run_id, "--repo", repository,
                        "--name", artifact, "--dir", str(destination)], check=True)
    else:
        subprocess.run(["gh", "release", "download", f"v{version}", "--repo", repository,
                        "--pattern", archive_name, "--pattern", "SHA256SUMS.txt",
                        "--dir", str(destination)], check=True)
    archive = destination / archive_name
    manifest = destination / "SHA256SUMS.txt"
    entries = [line.split() for line in manifest.read_text(encoding="utf-8").splitlines()]
    digests = [parts[0] for parts in entries
               if len(parts) == 2 and parts[1].lstrip("*") == archive_name]
    if len(digests) != 1 or hashlib.sha256(archive.read_bytes()).hexdigest() != digests[0]:
        raise ValueError(f"SHA-256 mismatch or missing checksum for {archive_name}")
    with zipfile.ZipFile(archive) as zipped:
        if zipped.read(f"{archive.stem}/VERSION").decode("utf-8").strip() != version:
            raise ValueError("SDK archive VERSION differs from selected version file")
    print(f"Verified SDK input: {archive}", flush=True)
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as stream:
            stream.write(f"version={version}\narchive={archive_name}\n")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write(f"### Package build ({platform}/{arch})\n\nVersion: **{version}**\n\n"
                         f"Version file: `{source}`\n\nVerified SDK archive: `{archive_name}`\n")
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", required=True, choices=sorted({p for p, _ in TARGETS}))
    parser.add_argument("--arch", default="wasm", choices=["wasm", "x86_64", "arm64"])
    parser.add_argument("--destination", type=Path, default=ROOT / "build/sdk-input")
    args = parser.parse_args()
    prepare(args.platform, args.arch, args.destination)


if __name__ == "__main__":
    main()
