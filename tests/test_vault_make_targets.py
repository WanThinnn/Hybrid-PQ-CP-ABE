# SPDX-License-Identifier: Apache-2.0
"""Exercise the real Makefile with fake tools; no native/plugin compilation."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MAKE = shutil.which("make")


@unittest.skipUnless(os.name != "nt" and MAKE, "Linux Make required; run under WSL/CI")
class VaultMakeTargets(unittest.TestCase):
    def test_vault_targets_never_enter_native_dependency_graph(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copy2(ROOT / "Makefile", root / "Makefile")
            tools = root / "fake-tools"
            tools.mkdir()
            trace = root / "calls.txt"
            fake_go = tools / "go"
            fake_go.write_text('#!/bin/sh\nprintf "go %s\\n" "$*" >> "$TEST_TRACE"\n', encoding="utf-8")
            fake_go.chmod(0o755)
            scripts = root / "scripts"
            scripts.mkdir()
            (scripts / "linux-hardening.py").write_text("print('-fixture-hardening')\n", encoding="utf-8")
            (scripts / "build-deps.sh").write_text("echo NATIVE_BUILD >> \"$TEST_TRACE\"\nexit 91\n", encoding="utf-8")
            http = root / "plugins/vault/tests"
            http.mkdir(parents=True)
            (http / "test_vault.py").write_text(
                "import os\nfrom pathlib import Path\np=Path(os.environ['TEST_TRACE'])\n"
                "with p.open('a') as f:f.write('HTTP_TEST\\n')\n", encoding="utf-8")
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ["PATH"], TEST_TRACE=str(trace))
            for target in ("vault", "vault", "test-vault", "test-vault"):
                result = subprocess.run([MAKE, target, "VERSION_FILE=VERSION-DEV"], cwd=root,
                    env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            calls = trace.read_text(encoding="utf-8").splitlines()
            self.assertEqual(calls, ["go run scripts/build-vault.go"] * 2 +
                ["go run scripts/build-vault.go -test", "HTTP_TEST"] * 2)


if __name__ == "__main__":
    unittest.main()
