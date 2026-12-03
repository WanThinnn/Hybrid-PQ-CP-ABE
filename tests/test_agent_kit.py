"""Offline distribution/export checks; fixture packages never contain real crypto."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bindings/python"))
import pq_cp_abe_agent_kit as kit


class AgentKitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sdk-skill-tests-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bundle = self.root / "bundle"
        kit.stage_kit(ROOT / "agent-kit", self.bundle, "9.8.7-beta")

    def run_command(self, command, **kwargs):
        result = subprocess.run(command, capture_output=True, text=True, **kwargs)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def assert_export(self, project, version="9.8.7-beta"):
        target = project / ".agents/skills" / kit.SKILL
        self.assertEqual(json.loads((target / "manifest.json").read_text())["sdk_version"], version)
        source = ROOT / "agent-kit/skills" / kit.SKILL
        for file in source.rglob("*.md"):
            self.assertEqual((target / file.relative_to(source)).read_bytes(), file.read_bytes())
        return target

    def test_export_preserves_application_and_refuses_existing_skill(self):
        project = self.root / "application"
        project.mkdir()
        (project / "AGENTS.md").write_bytes(b"application instructions")
        target = kit.export_kit(self.bundle, project)
        self.assert_export(project)
        (target / "SKILL.md").write_bytes(b"user customized skill")
        with self.assertRaises(FileExistsError):
            kit.export_kit(self.bundle, project)
        self.assertEqual((target / "SKILL.md").read_bytes(), b"user customized skill")
        self.assertEqual((project / "AGENTS.md").read_bytes(), b"application instructions")

    def test_refuses_empty_existing_destination(self):
        project = self.root / "application"
        (project / ".agents/skills" / kit.SKILL).mkdir(parents=True)
        with self.assertRaises(FileExistsError):
            kit.export_kit(self.bundle, project)

    def test_invalid_manifest_does_not_create_project(self):
        (self.bundle / "manifest.json").write_text('{"schema_version": 99}')
        project = self.root / "application"
        with self.assertRaises(ValueError):
            kit.export_kit(self.bundle, project)
        self.assertFalse(project.exists())

    def test_refuses_linked_agent_directory(self):
        project = self.root / "application"
        outside = self.root / "outside"
        project.mkdir()
        outside.mkdir()
        try:
            (project / ".agents").symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("Host cannot create directory symlinks")
        with self.assertRaises(ValueError):
            kit.export_kit(self.bundle, project)
        self.assertEqual(list(outside.iterdir()), [])

    def test_consumer_skill_references_are_self_contained(self):
        for page in (self.bundle / "skills" / kit.SKILL).rglob("*.md"):
            text = page.read_text(encoding="utf-8")
            self.assertNotIn(chr(0x2014), text)
            self.assertNotRegex(text, r"(?<![A-Za-z])[A-Za-z]:[/\\]")
            for link in re.findall(r"\]\(([^)]+)\)", text):
                if "://" not in link:
                    self.assertTrue((page.parent / link).is_file(), (page, link))

    def test_standalone_python_export_does_not_load_native(self):
        env = dict(os.environ, VERSION_FILE="VERSION", HCPABE_NATIVE_LIBRARY=str(self.root / "absent.dll"))
        project = self.root / "application"
        self.run_command([sys.executable, str(ROOT / "bindings/python/pq_cp_abe_agent_kit.py"), "export", str(project)], env=env)
        self.assert_export(project, (ROOT / "VERSION").read_text().strip())

    @unittest.skipUnless(shutil.which("node"), "Node is required")
    def test_node_cli_exports_without_wasm_and_refuses_overwrite(self):
        project = self.root / "application"
        env = dict(os.environ, VERSION_FILE="VERSION")
        command = ["node", str(ROOT / "bindings/wasm/cli.mjs"), "agent-kit", "export", str(project)]
        self.run_command(command, env=env)
        target = self.assert_export(project, (ROOT / "VERSION").read_text().strip())
        (target / "SKILL.md").write_bytes(b"user edit")
        failed = subprocess.run(command, capture_output=True, env=env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual((target / "SKILL.md").read_bytes(), b"user edit")

    @unittest.skipUnless(shutil.which("npm") and shutil.which("node"), "npm and Node required")
    def test_export_from_installed_npm_tarball_without_wasm_initialization(self):
        spec = importlib.util.spec_from_file_location("npm_kit_test", ROOT / "bindings/npm/pack_release.py")
        npm_pack = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(npm_pack)
        archive = self.root / "wasm.zip"
        with zipfile.ZipFile(archive, "w") as zipped:
            for name in npm_pack.RUNTIME | npm_pack.REQUIRED_NOTICES | {"VERSION"}:
                zipped.writestr("wasm/" + name, "9.8.7-beta" if name == "VERSION" else "not executable fixture")
        stage = self.root / "npm-package"
        stage.mkdir()
        npm_pack.stage_package(archive, stage, "9.8.7-beta")
        npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
        env = dict(os.environ, npm_config_cache=str(self.root / "npm-cache"))
        packed = self.run_command([npm, "pack", "--ignore-scripts", "--offline", "--json"], cwd=stage, env=env)
        tarball = stage / json.loads(packed.stdout)[0]["filename"]
        consumer = self.root / "node-consumer"
        consumer.mkdir()
        (consumer / "package.json").write_text('{"private":true}')
        self.run_command([npm, "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", str(tarball)], cwd=consumer, env=env)
        cli = consumer / "node_modules/@wanthinnn/pq-cp-abe/bindings/wasm/cli.mjs"
        project = self.root / "exported-from-npm"
        self.run_command(["node", str(cli), "agent-kit", "export", str(project)], cwd=consumer)
        self.assert_export(project)

    @unittest.skipIf(sys.platform == "darwin", "Fixture binaries cannot satisfy Mach-O architecture validation")
    def test_export_from_installed_wheel_without_native_loading(self):
        if importlib.util.find_spec("setuptools") is None or importlib.util.find_spec("wheel") is None:
            self.skipTest("setuptools and wheel required")
        repository = self.root / "wheel-source"
        source = repository / "bindings/python"
        shutil.copytree(ROOT / "bindings/python", source, ignore=shutil.ignore_patterns(
            "__pycache__", "*.egg-info", "build", "dist", "repaired", "release-licenses", "_libs"))
        shutil.copytree(ROOT / "agent-kit", repository / "agent-kit")
        (repository / "VERSION").write_text("9.8.7-beta\n")
        libs = source / "pq_cp_abe/_libs"
        libs.mkdir()
        extension = "dll" if os.name == "nt" else "so"
        (libs / f"libhybrid-pq-cp-abe.{extension}").write_bytes(b"not a loadable native library")
        if os.name == "nt":
            (libs / "libcircl_ffi.dll").write_bytes(b"not a loadable CIRCL runtime")
        for name in ("LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt", "vendor/cover_crypt/LICENSE.md"):
            file = source / "release-licenses" / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("fixture license")
        env = dict(os.environ, VERSION_FILE="VERSION")
        self.run_command([sys.executable, "setup.py", "bdist_wheel"], cwd=source, env=env)
        wheel = next((source / "dist").glob("*.whl"))
        with zipfile.ZipFile(wheel) as archive:
            self.assertIn("pq_cp_abe/_agent_kit/skills/pqabe-sdk-usage/references/native.md", archive.namelist())
            entry = next(n for n in archive.namelist() if n.endswith(".dist-info/entry_points.txt"))
            self.assertIn(b"pq-cp-abe-agent-kit = pq_cp_abe_agent_kit:main", archive.read(entry))
        installed = self.root / "installed-wheel"
        self.run_command([sys.executable, "-m", "pip", "install", "--no-index", "--no-deps", "--target", str(installed), str(wheel)])
        project = self.root / "exported-from-wheel"
        code = "import sys; sys.path.insert(0,sys.argv[1]); import pq_cp_abe_agent_kit as k; k.main(['export',sys.argv[2]])"
        self.run_command([sys.executable, "-S", "-c", code, str(installed), str(project)], cwd=self.root)
        self.assert_export(project)


if __name__ == "__main__":
    unittest.main()
