"""Offline checks for manual SDK artifact selection and version validation."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("sdk_input", ROOT / "scripts/prepare-sdk-input.py")
SDK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SDK)


class SDKInputTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "VERSION").write_text("6.2.0\n")
        (self.root / "VERSION-DEV").write_text("6.2.1-beta\n")
        for context in (patch.object(SDK, "ROOT", self.root), patch.dict(os.environ, {
            "VERSION_FILE": "VERSION-DEV", "SDK_RUN_ID": "1234", "PUBLISH": "false",
            "GITHUB_REPOSITORY": "example/sdk", "GITHUB_SHA": "abc123", "GITHUB_OUTPUT": "",
            "GITHUB_STEP_SUMMARY": "",
        })):
            context.start()
            self.addCleanup(context.stop)
        self.metadata = {"path": ".github/workflows/release.yml", "status": "completed",
                         "conclusion": "success", "head_sha": "abc123", "event": "workflow_dispatch"}

    def api(self, command, **kwargs):
        if "--paginate" in command:
            return "\n".join(("release-wasm" if platform == "wasm" else f"release-{platform}-{arch}")
                             + "-v6.2.1-beta" for platform, arch in SDK.TARGETS)
        return json.dumps(self.metadata)

    def download(self, command, **kwargs):
        self.command = command
        destination = Path(command[command.index("--dir") + 1])
        name = self.archive_name
        archive = destination / name
        with zipfile.ZipFile(archive, "w") as zipped:
            zipped.writestr(f"{archive.stem}/VERSION", self.archive_version)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (destination / "SHA256SUMS.txt").write_text(f"{digest}  {name}\n")

    def prepare(self, platform="wasm", arch="wasm", version="6.2.1-beta"):
        label = "win" if platform == "windows" else platform
        suffix = "wasm" if platform == "wasm" else f"{label}_{arch}"
        self.archive_name = f"libhybrid-pq-cp-abe_{suffix}_v{version}.zip"
        self.archive_version = version
        return SDK.prepare(platform, arch, self.root / "download")

    def test_artifact_selection_for_every_target(self):
        for platform, arch in sorted(SDK.TARGETS):
            with self.subTest(platform=platform, arch=arch), tempfile.TemporaryDirectory() as folder:
                with patch.object(SDK.subprocess, "check_output", side_effect=self.api), \
                        patch.object(SDK.subprocess, "run", side_effect=self.download):
                    self.archive_name = "libhybrid-pq-cp-abe_" + (
                        "wasm" if platform == "wasm" else
                        f"{'win' if platform == 'windows' else platform}_{arch}") + "_v6.2.1-beta.zip"
                    self.archive_version = "6.2.1-beta"
                    SDK.prepare(platform, arch, Path(folder) / "input")
                expected = "release-wasm" if platform == "wasm" else f"release-{platform}-{arch}"
                self.assertIn(expected + "-v6.2.1-beta", self.command)
                self.assertEqual(self.command[:4], ["gh", "run", "download", "1234"])

    def test_dev_cannot_publish_or_fall_back_to_release(self):
        for changes, message in (({"PUBLISH": "true"}, "Publishing requires VERSION"),
                                  ({"SDK_RUN_ID": ""}, "requires sdk_run_id")):
            with patch.dict(os.environ, changes), patch.object(SDK.subprocess, "run") as download:
                with self.assertRaisesRegex(ValueError, message):
                    self.prepare()
                download.assert_not_called()

    def test_rejects_wrong_source_or_incomplete_run(self):
        for changes in ({"head_sha": "other"}, {"conclusion": "failure"},
                        {"status": "in_progress"}, {"path": ".github/workflows/other.yml"},
                        {"event": "pull_request"}):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as folder:
                metadata = dict(self.metadata, **changes)
                with patch.object(SDK.subprocess, "check_output", return_value=json.dumps(metadata)), \
                        patch.object(SDK.subprocess, "run") as download:
                    with self.assertRaises(ValueError):
                        SDK.prepare("wasm", "wasm", Path(folder) / "input")
                    download.assert_not_called()

    def test_stable_release_download_remains_available(self):
        with patch.dict(os.environ, {"VERSION_FILE": "VERSION", "SDK_RUN_ID": ""}), \
                patch.object(SDK.subprocess, "run", side_effect=self.download):
            self.prepare(version="6.2.0")
        self.assertEqual(self.command[:4], ["gh", "release", "download", "v6.2.0"])

    def test_mismatched_archive_version_is_rejected(self):
        def wrong_version(command, **kwargs):
            self.archive_version = "6.2.0"
            self.download(command, **kwargs)
        with patch.object(SDK.subprocess, "check_output", side_effect=self.api), \
                patch.object(SDK.subprocess, "run", side_effect=wrong_version):
            with self.assertRaisesRegex(ValueError, "archive VERSION"):
                self.prepare()

    def test_tampered_archive_is_rejected(self):
        def tamper(command, **kwargs):
            self.download(command, **kwargs)
            path = self.root / "download" / self.archive_name
            path.write_bytes(path.read_bytes() + b"tampered")
        with patch.object(SDK.subprocess, "check_output", side_effect=self.api), \
                patch.object(SDK.subprocess, "run", side_effect=tamper):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                self.prepare()

    def test_legacy_artifact_name_remains_supported(self):
        with patch.object(SDK.subprocess, "check_output", side_effect=[json.dumps(self.metadata), "release-wasm\n"]), \
                patch.object(SDK.subprocess, "run", side_effect=self.download):
            self.prepare()
        self.assertIn("release-wasm", self.command)

    def test_missing_artifact_is_rejected_before_download(self):
        with patch.object(SDK.subprocess, "check_output", side_effect=[json.dumps(self.metadata), "release-wasm-v6.2.0\n"]), \
                patch.object(SDK.subprocess, "run") as download:
            with self.assertRaisesRegex(ValueError, "no available artifact"):
                self.prepare()
            download.assert_not_called()

    def test_summary_and_output_show_resolved_version(self):
        summary = self.root / "summary.md"
        output = self.root / "outputs.txt"
        with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(output)}), \
                patch.object(SDK.subprocess, "check_output", side_effect=self.api), \
                patch.object(SDK.subprocess, "run", side_effect=self.download):
            self.prepare()
        self.assertIn("Version: **6.2.1-beta**", summary.read_text(encoding="utf-8"))
        self.assertIn("version=6.2.1-beta\n", output.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
