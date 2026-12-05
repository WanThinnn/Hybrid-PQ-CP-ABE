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
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/package-release.py"
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
TAG = f"v{VERSION}"
SPEC = importlib.util.spec_from_file_location("package_release", SCRIPT)
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)
NPM_SPEC = importlib.util.spec_from_file_location("npm_pack_release", ROOT / "bindings/npm/pack_release.py")
NPM = importlib.util.module_from_spec(NPM_SPEC)
NPM_SPEC.loader.exec_module(NPM)


class ReleasePackageTests(unittest.TestCase):
    def test_macos_install_names_are_changed_before_signing_final_cli_and_library(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory)
            (package / 'lib').mkdir()
            library = package / 'lib/libhybrid-pq-cp-abe.dylib'
            library.write_bytes(b'fixture')
            with patch.object(PACKAGE.subprocess, 'run') as run:
                PACKAGE.prepare_shared_libraries(package, 'macos')
            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(commands, [
                ['install_name_tool', '-id', '@rpath/libhybrid-pq-cp-abe.dylib', str(library)],
                ['codesign', '--force', '--sign', '-', str(library)],
                ['codesign', '--force', '--sign', '-', str(package / 'bin/pq-cp-abe')],
            ])

    def setUp(self):
        # These fixtures provide VERSION; do not inherit the CI build selection.
        selection = patch.dict(os.environ, {"VERSION_FILE": "VERSION"})
        selection.start()
        self.addCleanup(selection.stop)

    def test_wasm_manifest_contains_all_shipped_binding_modules(self):
        source = ROOT / "bindings/wasm"
        modules = {path.relative_to(source).as_posix() for path in source.rglob("*.mjs")}
        # CLI-only modules are staged under bindings/wasm by the npm packager.
        modules -= {"cli.mjs", "selftest.mjs", "agent-kit.mjs"}
        self.assertFalse(modules - set(PACKAGE.WASM_FILES),
                         f"Missing WASM release modules: {sorted(modules - set(PACKAGE.WASM_FILES))}")

    def test_wasm_archive_preserves_every_runtime_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(ROOT / "agent-kit", root / "agent-kit")
            inputs = [f"lib/wasm/{name}" for name in PACKAGE.WASM_FILES]
            inputs += [f"include/hybrid_pq_cp_abe/{name}" for name in PACKAGE.PUBLIC_HEADERS]
            inputs += ["LICENSE", "NOTICE.md", "VERSION",
                       "bindings/wasm/README.md", "bindings/ffi/circl/go.mod",
                       "go/LICENSE", "go/PATENTS"]
            for name in inputs:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(f"fixture:{name}".encode())
            package = root / "package"
            with patch.object(PACKAGE.subprocess, "check_output", return_value=str(root / "go")), \
                    patch.object(PACKAGE, "stage_emscripten_notices"):
                PACKAGE.stage_wasm_package(root, package)
            archive = root / "package.zip"
            PACKAGE.write_archive(package, archive)
            with zipfile.ZipFile(archive) as zipped:
                self.assertIn("package/agent-kit/skills/pqabe-sdk-usage/SKILL.md", zipped.namelist())
                manifest = json.loads(zipped.read("package/agent-kit/manifest.json"))
                self.assertEqual(manifest["sdk_version"], (package / "VERSION").read_text().strip())
                for name in PACKAGE.WASM_FILES:
                    self.assertEqual(zipped.read(f"package/lib/wasm/{name}"),
                                     (root / "lib/wasm" / name).read_bytes())

    def test_rust_missing_license_blocks_packaging_before_go_collection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "dependency"
            source.mkdir()
            dependency = {"id": "external", "name": "external", "version": "1.0.0",
                          "license": "MIT", "manifest_path": str(source / "Cargo.toml")}
            with patch.object(PACKAGE.subprocess, "check_output", return_value=json.dumps({"packages": [dependency]})), \
                    patch.object(PACKAGE, "go_dependency_modules") as go:
                with self.assertRaisesRegex(RuntimeError, "No nonempty license text"):
                    PACKAGE.collect_notices(root, root / "package")
                go.assert_not_called()

    def test_sdk_bridge_license_fallback_is_copied_into_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "LICENSE").write_text("SDK license text")
            source = root / "bindings/ffi/rabe"
            source.mkdir(parents=True)
            dependency = {"id": "bridge", "name": "hcpabe-rabe-ffi", "version": "0.1.0",
                          "license": "Apache-2.0", "source": None,
                          "manifest_path": str(source / "Cargo.toml")}
            package = root / "package"
            with patch.object(PACKAGE.subprocess, "check_output", return_value=json.dumps({"packages": [dependency]})), \
                    patch.object(PACKAGE, "go_dependency_modules", return_value=[]), \
                    patch.object(PACKAGE, "generate_third_party_licenses"):
                PACKAGE.collect_notices(root, package)
            self.assertEqual((package / "licenses/rust/hcpabe-rabe-ffi-0.1.0/SDK-LICENSE").read_text(), "SDK license text")

    def fixture(self, root, target):
        shutil.copytree(ROOT / "agent-kit", root / "agent-kit")
        core, dependencies = PACKAGE.required_outputs(target)
        names = [f"build/artifacts/{target}/{name}" for name in core]
        names += [f"build/deps/{target}/lib/{name}" for name in dependencies]
        names += [f"build/deps/{target}/include/{name}" for name in (
            "cryptopp/aes.h", "rabe/rabe_ffi.h", "liboqs/oqs/oqs.h",
            "circl/circl_ffi.h", "circl/cpabe_tkn20.h",
            "covercrypt/covercrypt_ffi.h", "pqc-underskrift/pqc_underskrift_ffi.h")]
        names += [f"include/hybrid_pq_cp_abe/{name}" for name in PACKAGE.PUBLIC_HEADERS]
        # Build-only files must not leak into consumer archives.
        names += ["include/hybrid_pq_cp_abe/common-utils.h", "include/private/fixture.h",
                  f"build/deps/{target}/lib/cryptopp/vendor-library.a",
                  "LICENSE", "NOTICE.md", "README.md", "VERSION"]
        for name in names:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(f"{VERSION}\n".encode() if name == "VERSION" else b"fixture-build-output")

    def test_all_platform_layouts_include_headers_libraries_and_cli(self):
        for target, arch in PACKAGE.TARGETS:
            with self.subTest(target=target, arch=arch), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root, target)
                package = root / "package"
                PACKAGE.stage_package(root, package, target)
                self.assertEqual(json.loads((package / "agent-kit/manifest.json").read_text())["sdk_version"], VERSION)
                self.assertTrue((package / "agent-kit/skills/pqabe-sdk-usage/references/native.md").is_file())
                core, dependencies = PACKAGE.required_outputs(target)
                for name in core:
                    folder = "bin" if name in {"pq-cp-abe", "pq-cp-abe.exe"} else "lib"
                    self.assertTrue((package / folder / name).is_file())
                self.assertFalse((package / "lib/deps").exists())
                headers = {p.relative_to(package / "include").as_posix()
                           for p in (package / "include").rglob("*") if p.is_file()}
                self.assertEqual(headers, {f"hybrid_pq_cp_abe/{name}" for name in PACKAGE.PUBLIC_HEADERS})
                expected_libraries = {name for name in core if name not in {"pq-cp-abe", "pq-cp-abe.exe"}}
                if target == "windows":
                    expected_libraries |= {"libcircl_ffi.dll", "libcircl_ffi.lib"}
                    self.assertTrue((package / "bin/libcircl_ffi.dll").is_file())
                    self.assertTrue((package / "lib/libcircl_ffi.dll").is_file())
                self.assertEqual({p.name for p in (package / "lib").iterdir()}, expected_libraries)

    def test_dev_version_is_packaged_without_overwriting_stable_version(self):
        for target, arch in PACKAGE.TARGETS:
            with self.subTest(target=target, arch=arch), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root, target)
                (root / "VERSION-DEV").write_text("6.2.1-beta\n", encoding="utf-8")
                with patch.dict(os.environ, {"VERSION_FILE": "VERSION-DEV"}):
                    PACKAGE.stage_package(root, root / "package", target)
                self.assertEqual((root / "package/VERSION").read_text().strip(), "6.2.1-beta")
                self.assertEqual((root / "VERSION").read_text().strip(), VERSION)

    def test_public_headers_compile_without_vendor_include_paths(self):
        compilers = [(shutil.which("gcc"), "c", "c11"), (shutil.which("g++"), "cpp", "c++17")]
        if not all(compiler for compiler, _, _ in compilers):
            self.skipTest("GCC and G++ required for standalone C/C++ header checks")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            headers = root / "source/include/hybrid_pq_cp_abe"
            headers.mkdir(parents=True)
            for name in PACKAGE.PUBLIC_HEADERS:
                content = ('#define HCPABE_LIB_VERSION "0.0.0-test"\n' if name == "version.h"
                           else (ROOT / "include/hybrid_pq_cp_abe" / name).read_text(encoding="utf-8"))
                (headers / name).write_text(content, encoding="utf-8")
            PACKAGE.stage_public_headers(root / "source", root / "sdk/include/hybrid_pq_cp_abe")
            # A consumer includes only the umbrella, but must see every public API.
            declarations = "\n".join((headers / name).read_text(encoding="utf-8")
                                     for name in PACKAGE.PUBLIC_HEADERS)
            functions = sorted(set(re.findall(
                r"^\s*LIB_API[ \t]+[^;{}]*?\b([A-Za-z_]\w*)\s*\(",
                declarations, re.MULTILINE)))
            self.assertTrue(functions, "Expected exported public functions")
            program = ('#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"\n'
                       '#ifndef HCPABE_LIB_VERSION\n#error Missing SDK version\n#endif\n'
                       'int main(void) {\n'
                       + "\n".join(f"    (void)&{name};" for name in functions)
                       + '\n    return 0;\n}\n')
            for compiler, extension, standard in compilers:
                with self.subTest(language=extension):
                    source = root / f"consumer.{extension}"
                    source.write_text(program, encoding="utf-8")
                    result = subprocess.run([compiler, f"-std={standard}", "-fsyntax-only",
                                             "-I", str(root / "sdk/include"), str(source)],
                                            capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)



    def test_missing_dll_import_library_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root, "windows")
            (root / "build/artifacts/windows/libhybrid-pq-cp-abe_dll.lib").unlink()
            with self.assertRaises(FileNotFoundError):
                PACKAGE.stage_package(root, root / "package", "windows")

    def test_lfs_pointer_is_not_a_binary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "library.a"
            path.write_text("version https://git-lfs.github.com/spec/v1\noid sha256:123\n")
            with self.assertRaises(ValueError):
                PACKAGE.require_file(path)

    def test_epoch_dated_dependency_license_can_be_zipped(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "package"
            package.mkdir()
            license = package / "LICENSE"
            license.write_bytes(b"original license text")
            os.utime(license, (0, 0))
            archive = Path(directory) / "package.zip"
            PACKAGE.write_archive(package, archive)
            with zipfile.ZipFile(archive) as zipped:
                self.assertEqual(zipped.read("package/LICENSE"), b"original license text")
                self.assertEqual(zipped.getinfo("package/LICENSE").date_time[0], 1980)

    def test_license_collection_skips_build_caches(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            destination = root / "licenses"
            for name in ("LICENSE", "nested/NOTICE", "target/LICENSE", ".git/NOTICE", "node_modules/LICENSE"):
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(name, encoding="utf-8")
            copied = PACKAGE.license_files(source, destination)
            relative = {path.relative_to(destination).as_posix() for path in copied}
            self.assertEqual(relative, {"LICENSE", "nested/NOTICE"})
            self.assertFalse((destination / "target/LICENSE").exists())

    def test_npm_stage_preserves_all_sdk_runtime_files(self):
        # Build from the SDK manifest, independently of npm's allowlist, so a
        # newly shipped module cannot disappear silently during npm staging.
        runtime = {f"lib/wasm/{name}" for name in PACKAGE.WASM_FILES if not name.endswith(".a")}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "wasm.zip"
            with zipfile.ZipFile(archive, "w") as zipped:
                for name in runtime | NPM.REQUIRED_NOTICES | {"VERSION"}:
                    zipped.writestr("wasm/" + name, VERSION if name == "VERSION" else f"fixture:{name}")
            stage = root / "package"
            stage.mkdir()
            NPM.stage_package(archive, stage, VERSION)
            for name in sorted(runtime):
                with self.subTest(runtime=name):
                    self.assertTrue((stage / name).is_file(), f"npm package dropped SDK runtime: {name}")
                    self.assertEqual((stage / name).read_text(), f"fixture:{name}")

    def test_npm_package_requires_each_emscripten_notice(self):
        notices = {"licenses/emscripten/LICENSE", "licenses/emscripten/musl/COPYRIGHT",
                   "licenses/emscripten/libcxx/LICENSE.TXT", "licenses/emscripten/libcxxabi/LICENSE.TXT"}
        names = NPM.RUNTIME | NPM.REQUIRED_NOTICES | notices | {"VERSION"}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "wasm.zip"
            for missing in sorted(notices):
                with self.subTest(missing=missing):
                    with zipfile.ZipFile(archive, "w") as zipped:
                        for name in names - {missing}:
                            zipped.writestr("wasm/" + name, VERSION if name == "VERSION" else "fixture")
                    with self.assertRaises(ValueError) as error:
                        NPM.stage_package(archive, root / "unused", VERSION)
                    self.assertIn(missing, str(error.exception))
            with zipfile.ZipFile(archive, "w") as zipped:
                for name in names:
                    zipped.writestr("wasm/" + name, VERSION if name == "VERSION" else "fixture")
            stage = root / "package"
            stage.mkdir()
            NPM.stage_package(archive, stage, VERSION)
            for name in notices:
                self.assertEqual((stage / name).read_text(), "fixture")

    def test_go_graph_collects_native_and_wasm_without_vcs_scans(self):
        native = {"Module": {"Path": "example/native", "Version": "v1.0.0", "Dir": "/native"}}
        wasm = {"Module": {"Path": "example/wasm", "Version": "v2.0.0", "Dir": "/wasm"}}
        with patch.object(PACKAGE.subprocess, "check_output", side_effect=[json.dumps(native), json.dumps(wasm)]) as command:
            modules = PACKAGE.go_dependency_modules(ROOT, include_wasm=True)
        self.assertEqual({module["Path"] for module, _ in modules}, {"example/native", "example/wasm"})
        self.assertEqual(command.call_count, 2)
        for call in command.call_args_list:
            self.assertIn("-buildvcs=false", call.args[0])
        wasm_env = command.call_args_list[1].kwargs["env"]
        self.assertEqual((wasm_env["GOOS"], wasm_env["GOARCH"], wasm_env["CGO_ENABLED"]), ("js", "wasm", "0"))

    def test_unsafe_versions_are_rejected(self):
        for version in ("", "../escape", "a/b", "v", "a;command", "a\ncommand"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                PACKAGE.version_string(version)
        self.assertEqual(PACKAGE.version_string("v5.2.0-rc1"), "5.2.0-rc1")

    def test_publish_requires_exactly_all_platform_archives(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            command = [sys.executable, str(SCRIPT), "--verify-assets", str(output), "--version", TAG]
            result = subprocess.run(command, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            for target, arch in PACKAGE.TARGETS:
                (output / (PACKAGE.archive_name(target, arch, VERSION) + ".zip")).touch()
            result = subprocess.run(command, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            (output / "unexpected.zip").touch()
            result = subprocess.run(command, capture_output=True)
            self.assertNotEqual(result.returncode, 0)


    def test_publish_requires_wasm_asset_when_enabled(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            command = [sys.executable, str(SCRIPT), "--verify-assets", str(output),
                       "--include-vault", "--include-wasm", "--version", TAG]
            for target, arch in PACKAGE.TARGETS:
                (output / (PACKAGE.archive_name(target, arch, VERSION) + ".zip")).touch()
            (output / f"vault-plugin-abe_linux_x86_64_{TAG}.zip").touch()
            missing = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(missing.returncode, 0)
            name = f"libhybrid-pq-cp-abe_wasm_{TAG}.zip"
            self.assertIn(name, missing.stderr)
            (output / name).touch()
            complete = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(complete.returncode, 0, complete.stderr)

    def test_vault_package_requires_the_shared_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = ["build/artifacts/linux/vault/vault-plugin-abe", "LICENSE", "NOTICE", "VERSION",
                      "plugins/vault/README.md", "plugins/vault/docs/testing.md", "plugins/vault/docs/authority.md",
                      "plugins/vault/docs/licensing.md", "plugins/vault/vault-plugin-abe/go.mod", "scripts/covercrypt-demo.json"]
            for name in inputs:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / name).read_bytes() if name in (
                    "plugins/vault/docs/licensing.md", "plugins/vault/vault-plugin-abe/go.mod") else b"fixture-package-input")
            with self.assertRaises(FileNotFoundError):
                PACKAGE.stage_vault_package(root, root / "package")
            library = root / "build/artifacts/linux/vault/libhybrid-pq-cp-abe.so"
            library.write_bytes(b"fixture-library")
            package = root / "package"
            PACKAGE.stage_vault_package(root, package)
            for name in ("vault-plugin-abe", library.name, "config/covercrypt-demo.json", "PACKAGE.md", "docs/authority.md",
                         "docs/testing.md", "docs/licensing.md", "licenses/vault/go.mod"):
                self.assertTrue((package / name).is_file(), name)
            archive = root / "package.zip"
            PACKAGE.write_archive(package, archive)
            with zipfile.ZipFile(archive) as zipped:
                self.assertEqual(zipped.read("package/docs/licensing.md"),
                                 (ROOT / "plugins/vault/docs/licensing.md").read_bytes())
                self.assertEqual(zipped.read("package/licenses/vault/go.mod"),
                                 (ROOT / "plugins/vault/vault-plugin-abe/go.mod").read_bytes())
                self.assertIn(b"docs/licensing.md", zipped.read("package/PACKAGE.md"))

            dev_version = root / "VERSION-DEV"
            dev_version.write_text("6.2.0-beta\n", encoding="utf-8")
            dev_package = root / "package-dev"
            PACKAGE.stage_vault_package(root, dev_package, version_file=dev_version)
            self.assertEqual((dev_package / "VERSION").read_text(encoding="utf-8"), "6.2.0-beta\n")
            self.assertEqual((root / "VERSION").read_bytes(), b"fixture-package-input")

            (root / "plugins/vault/docs/licensing.md").unlink()
            with self.assertRaisesRegex(FileNotFoundError, "licensing.md"):
                PACKAGE.stage_vault_package(root, root / "missing-license-guide")

    def test_vault_mpl_source_links_match_pinned_modules(self):
        import re
        manifest = (ROOT / "plugins/vault/vault-plugin-abe/go.mod").read_text(encoding="utf-8")
        guide = (ROOT / "plugins/vault/docs/licensing.md").read_text(encoding="utf-8")
        for name in ("api", "sdk"):
            module = f"github.com/hashicorp/vault/{name}"
            version = re.search(re.escape(module) + r"\s+(v\S+)", manifest)[1]
            self.assertIn(f"https://proxy.golang.org/{module}/@v/{version}.zip", guide)
            self.assertIn(f"go mod download -json {module}@{version}", guide)
        self.assertNotRegex(manifest, r"(?m)^replace\s")

    def test_publish_requires_linux_named_vault_asset_when_enabled(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            command = [sys.executable, str(SCRIPT), "--verify-assets", str(output),
                       "--include-vault", "--version", TAG]
            for target, arch in PACKAGE.TARGETS:
                (output / (PACKAGE.archive_name(target, arch, VERSION) + ".zip")).touch()
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            name = PACKAGE.vault_archive_name("x86_64", VERSION) + ".zip"
            self.assertEqual(name, f"vault-plugin-abe_linux_x86_64_{TAG}.zip")
            asset = output / name
            asset.touch()
            result = subprocess.run(command, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            asset.rename(output / name.replace("_linux_", "_windows_"))
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
