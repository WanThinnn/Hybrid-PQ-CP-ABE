# SPDX-License-Identifier: Apache-2.0
"""Exercise the generator's actual inventory code without compiling dependencies."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
SCRIPT = ROOT / "scripts/gen-third-party-licenses.sh"
INVENTORY = SCRIPT.read_text(encoding="utf-8").split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]


@contextmanager
def working_directory(path):
    previous = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


class LicenseGeneratorTests(unittest.TestCase):
    def generate(self, root, include_vault, *, missing_vault_license=False):
        def write(name, content):
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            return target

        rust = write("vendor/rabe/LICENSE", "RABE LICENSE TEXT")
        for name in ("rabe", "covercrypt", "pqc-underskrift"):
            write(f"bindings/ffi/{name}/Cargo.toml", "fixture")
        write("bindings/ffi/circl/go.mod", "fixture")
        write("plugins/vault/vault-plugin-abe/go.mod", "fixture")
        write("core-dependency/LICENSE", "CORE LICENSE TEXT")
        write("core-dependency/target/LICENSE", "EXCLUDED CACHE LICENSE")
        write("core-dependency/.git/NOTICE", "EXCLUDED GIT NOTICE")
        write("core-dependency/node_modules/LICENSE", "EXCLUDED NODE LICENSE")
        write("vault-dependency/NOTICE", "VAULT NOTICE TEXT")
        if not missing_vault_license:
            write("vault-dependency/LICENSE", "VAULT LICENSE TEXT")
        write("goroot/LICENSE", "GO RUNTIME LICENSE")
        write("goroot/PATENTS", "GO PATENT NOTICE")
        out = write("output.txt", "")
        calls = []

        def command(args, **kwargs):
            calls.append((args, kwargs))
            if args[:2] == ["rustup", "toolchain"]:
                return ""
            if args[0] == "cargo":
                return json.dumps({"packages": [{"id": "rabe", "name": "rabe", "version": "1",
                    "license": "MIT", "manifest_path": str(rust.parent / "Cargo.toml")} ]})
            if args[:3] == ["go", "env", "GOROOT"]:
                return str(root / "goroot")
            if args[:2] == ["go", "list"]:
                vault = "vault-plugin-abe" in str(kwargs["cwd"])
                modules = [("core-dependency", "example.org/core")]
                if vault:
                    modules.append(("vault-dependency", "example.org/vault"))
                return "\n".join(json.dumps({"Module": {"Path": name, "Version": "v1.0.0",
                    "Dir": str(root / directory)}}) for directory, name in modules)
            raise AssertionError(args)

        with working_directory(root), patch.object(sys, "argv", ["-", str(out), str(int(include_vault))]), \
                patch("subprocess.check_output", side_effect=command):
            exec(compile(INVENTORY, str(SCRIPT), "exec"), {})
        return out.read_text(encoding="utf-8"), calls

    def test_all_inventory_includes_vault_linux_graph_and_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            content, calls = self.generate(Path(directory), True)
        for text in ("RABE LICENSE TEXT", "CORE LICENSE TEXT", "VAULT LICENSE TEXT", "GO RUNTIME LICENSE", "GO PATENT NOTICE"):
            self.assertIn(text, content)
        self.assertNotIn("EXCLUDED", content)
        self.assertEqual(content.count("--- example.org/core v1.0.0 ---"), 1)
        vault = [(args, kw) for args, kw in calls if args[:2] == ["go", "list"] and "vault-plugin-abe" in str(kw["cwd"])]
        self.assertEqual(len(vault), 1)
        args, kwargs = vault[0]
        self.assertEqual(args[-1], "./cmd/vault-plugin-abe")
        self.assertEqual({k: kwargs["env"][k] for k in ("GOOS", "GOARCH", "CGO_ENABLED")},
                         {"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "1"})
        runtimes = [kw["cwd"].as_posix() for args, kw in calls if args[:3] == ["go", "env", "GOROOT"]]
        self.assertEqual(runtimes, ["bindings/ffi/circl", "plugins/vault/vault-plugin-abe"])

    def test_explicit_core_inventory_does_not_resolve_vault(self):
        with tempfile.TemporaryDirectory() as directory:
            content, calls = self.generate(Path(directory), False)
        self.assertNotIn("VAULT LICENSE TEXT", content)
        core = [kw for args, kw in calls if args[:2] == ["go", "list"]]
        self.assertEqual(len(core), 2)
        self.assertTrue(any(kw["env"].get("GOOS") == "js" and kw["env"].get("GOARCH") == "wasm" for kw in core))

    def test_vault_notice_without_license_text_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(SystemExit, "No nonempty license text.*example.org/vault"):
                self.generate(Path(directory), True, missing_vault_license=True)


if __name__ == "__main__":
    unittest.main()
