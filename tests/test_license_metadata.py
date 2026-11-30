# SPDX-License-Identifier: Apache-2.0
import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("license_metadata", ROOT / "scripts/license_metadata.py")
LICENSES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LICENSES)


class RustLicenseTests(unittest.TestCase):
    def package(self, source, name="external", registry=True):
        source.mkdir(parents=True, exist_ok=True)
        return {"name": name, "version": "1.0.0", "license": "Apache-2.0",
                "manifest_path": str(source / "Cargo.toml"),
                "source": "registry+example" if registry else None}

    def test_spdx_notice_empty_file_and_build_cache_do_not_replace_license_text(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = self.package(root / "dependency")
            source = Path(package["manifest_path"]).parent
            for name, content in [("NOTICE", "copyright notice"), ("LICENSE", " \n")]:
                (source / name).write_text(content)
            for folder in ("target", ".git", "node_modules"):
                (source / folder).mkdir()
                (source / folder / "LICENSE").write_text("unrelated license")
            with self.assertRaisesRegex(RuntimeError, "external 1.0.0"):
                LICENSES.rust_license_files(package, root)
            (source / "LICENSE").write_text("actual license text")
            self.assertEqual({p.name for p in LICENSES.rust_license_files(package, root)}, {"LICENSE", "NOTICE"})

    def test_only_exact_sdk_bridge_manifests_can_use_project_license(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "LICENSE").write_text("SDK license text")
            for manifest, name in LICENSES.SDK_BRIDGES.items():
                with self.subTest(bridge=name):
                    package = self.package((root / manifest).parent, name, registry=False)
                    self.assertEqual(LICENSES.rust_license_files(package, root), [root / "LICENSE"])
                    for changed in ({"name": "external"}, {"source": "registry+example"}, {"license": "MIT"}):
                        with self.assertRaises(RuntimeError):
                            LICENSES.rust_license_files(dict(package, **changed), root)
            outside = self.package(root / "other", "hcpabe-rabe-ffi", registry=False)
            with self.assertRaises(RuntimeError):
                LICENSES.rust_license_files(outside, root)

    def test_missing_sdk_root_license_still_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = self.package(root / "bindings/ffi/rabe", "hcpabe-rabe-ffi", registry=False)
            for content in (None, " "):
                if content is not None:
                    (root / "LICENSE").write_text(content)
                with self.assertRaises(RuntimeError):
                    LICENSES.rust_license_files(package, root)

    def test_explicit_workspace_license_is_required_and_resolved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = self.package(root / "workspace/member")
            source = Path(package["manifest_path"]).parent
            (source / "LICENSE").write_text("another valid license")
            package["license_file"] = "../terms.txt"
            with self.assertRaisesRegex(RuntimeError, "declared license_file"):
                LICENSES.rust_license_files(package, root)
            declared = root / "workspace/terms.txt"
            declared.write_text(" ")
            with self.assertRaises(RuntimeError):
                LICENSES.rust_license_files(package, root)
            declared.write_text("declared license text")
            self.assertIn(declared, LICENSES.rust_license_files(package, root))

    def test_reviewed_sources_are_version_revision_expression_and_checksum_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = self.package(root / "dependency")
            source = Path(package["manifest_path"]).parent
            vcs = source / ".cargo_vcs_info.json"
            vcs.write_text(json.dumps({"git": {"sha1": "1" * 40}}))
            text = root / "licenses/rust/external/LICENSE"
            text.parent.mkdir(parents=True)
            text.write_bytes(b"external license text")
            catalog = root / "licenses/rust/overrides.json"
            record = {"license": "Apache-2.0", "vcs_revision": "1" * 40,
                      "files": [{"path": "licenses/rust/external/LICENSE",
                                 "sha256": hashlib.sha256(text.read_bytes()).hexdigest()}]}
            catalog.write_text(json.dumps({"external@1.0.0": record}))
            self.assertEqual(set(LICENSES.rust_license_files(package, root)), {text, catalog})
            text.write_bytes(b"changed license")
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                LICENSES.rust_license_files(package, root)
            text.write_bytes(b"external license text")
            for change in ({"version": "2.0.0"}, {"license": "MIT"}, {"source": None}):
                with self.subTest(change=change), self.assertRaises(RuntimeError):
                    LICENSES.rust_license_files(dict(package, **change), root)
            vcs.write_text(json.dumps({"git": {"sha1": "2" * 40}}))
            with self.assertRaisesRegex(RuntimeError, "identity mismatch"):
                LICENSES.rust_license_files(package, root)
            vcs.write_text(json.dumps({"git": {"sha1": "1" * 40}}))
            record["files"][0]["path"] = "../outside-LICENSE"
            catalog.write_text(json.dumps({"external@1.0.0": record}))
            with self.assertRaisesRegex(RuntimeError, "unsafe"):
                LICENSES.rust_license_files(package, root)


if __name__ == "__main__":
    unittest.main()
