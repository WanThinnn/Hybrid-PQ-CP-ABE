# SPDX-License-Identifier: Apache-2.0
"""Offline workflow wiring checks; no actions, builds or publish calls are run."""
from pathlib import Path
import re
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


class WorkflowCompatibility(unittest.TestCase):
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
