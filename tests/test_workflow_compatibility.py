# SPDX-License-Identifier: Apache-2.0
"""Offline workflow wiring checks; no actions, builds or publish calls are run."""
from pathlib import Path
import re
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


class WorkflowCompatibility(unittest.TestCase):
    def test_manual_builds_select_version_and_keep_artifacts(self):
        for name in ("release.yml", "publish-npm.yml", "publish-pypi.yml", "publish-vault.yml"):
            with self.subTest(workflow=name):
                config = yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))
                # PyYAML's YAML 1.1 loader reads the Actions key `on` as True.
                inputs = config[True]["workflow_dispatch"]["inputs"]
                self.assertEqual(inputs["version_file"]["options"], ["VERSION", "VERSION-DEV"])
                self.assertEqual(inputs["version_file"]["default"], "VERSION-DEV")
                if name != "release.yml":
                    self.assertIs(inputs["publish"]["default"], False)
                uploads = [step for job in config["jobs"].values() for step in job.get("steps", [])
                           if step.get("uses", "").startswith("actions/upload-artifact@")]
                self.assertTrue(uploads)
                for upload in uploads:
                    artifact = upload.get("with", {}).get("name", "")
                    if artifact.startswith(("release-", "npm-package", "python-wheel-", "vault-plugin-linux-")):
                        self.assertRegex(artifact, r"-v\$\{\{ .*\.outputs\.version \}\}$")
                if name in ("publish-npm.yml", "publish-pypi.yml"):
                    self.assertIn("sdk_run_id", inputs)
                    self.assertEqual(config["permissions"]["actions"], "read")

    def test_manual_sdk_build_does_not_publish_and_archives_use_selected_version(self):
        config = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
        self.assertEqual(config["jobs"]["publish"]["if"], "github.event_name != 'workflow_dispatch'")
        for job in ("build", "build-wasm"):
            steps = config["jobs"][job]["steps"]
            packaging = [step["run"] for step in steps
                         if "scripts/package-release.py --" in step.get("run", "")]
            self.assertTrue(packaging)
            self.assertTrue(all('--version' in command and '$VERSION_FILE' in command
                                for command in packaging))
            upload = next(step for step in steps if step.get("with", {}).get("name", "").startswith("release-"))
            self.assertIn("SHA256SUMS.txt", upload["with"]["path"])

    def test_every_package_publishing_job_requires_explicit_true(self):
        publishing = {
            "publish-npm.yml": ("publish",),
            "publish-pypi.yml": ("attach-wheels", "publish"),
            "publish-vault.yml": ("attach",),
        }
        for workflow, jobs in publishing.items():
            config = yaml.safe_load((ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8"))
            for name in jobs:
                with self.subTest(workflow=workflow, job=name):
                    job = config["jobs"][name]
                    self.assertIn("inputs.publish == true", job["if"])
                    self.assertTrue(job["needs"])

    def test_dependencies_outputs_and_local_commands_resolve(self):
        paths = list((ROOT / ".github/workflows").glob("*.yml"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(workflow=path.name):
                config = yaml.safe_load(path.read_text(encoding="utf-8"))
                jobs = config["jobs"]
                for name, job in jobs.items():
                    needs = job.get("needs", [])
                    if isinstance(needs, str):
                        needs = [needs]
                    self.assertTrue(set(needs) <= jobs.keys(), (path, name, needs))
                    steps = job.get("steps", [])
                    ids = {step["id"] for step in steps if "id" in step}
                    content = yaml.safe_dump(job)
                    for identifier in re.findall(r"\bsteps\.([\w-]+)\.outputs\.", content):
                        self.assertIn(identifier, ids, (path, name, identifier))
                    for dependency, output in re.findall(r"\bneeds\.([\w-]+)\.outputs\.([\w-]+)", content):
                        self.assertIn(dependency, needs, (path, name, dependency))
                        self.assertIn(output, jobs[dependency].get("outputs", {}), (path, dependency, output))
                    for step in steps:
                        command = step.get("run", "")
                        for source in re.findall(r"\b(?:python3?|node|bash)\s+((?:scripts|tests|bindings)/[\w./-]+\.(?:py|mjs|sh))", command):
                            self.assertTrue((ROOT / source).is_file(), (path, name, source))
                        for folder, pattern in re.findall(r"unittest discover -s ([\w/.-]+) -p ([\w.*-]+)", command):
                            self.assertTrue(list((ROOT / folder).glob(pattern)), (path, folder, pattern))


if __name__ == "__main__":
    unittest.main()
