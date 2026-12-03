# SPDX-License-Identifier: Apache-2.0
"""Stage and export project-local SDK skills without loading native crypto."""
import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile

SKILL = "pqabe-sdk-usage"


def stage_kit(source, destination, version):
    """Build the same versioned bundle for ZIP, wheel and npm distributions."""
    source, destination = Path(source), Path(destination)
    if not version or any(c in version for c in "\r\n"):
        raise ValueError("Agent kit requires an SDK version")
    files = sorted(source.rglob("*.md"))
    if not (source / "skills" / SKILL / "SKILL.md").is_file():
        raise ValueError(f"Missing consumer skill in {source}")
    for file in files:
        if file.is_symlink() or not file.resolve().is_relative_to(source.resolve()):
            raise ValueError(f"Unsafe agent kit source: {file}")
        target = destination / file.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(file, target)
    manifest = {"schema_version": 1, "sdk_version": version, "skills": [SKILL]}
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def _safe_directory(path):
    try:
        path.mkdir()
    except FileExistsError:
        pass
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or path.is_symlink()
            or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
        raise ValueError(f"Refusing linked or non-directory export path: {path}")


def export_kit(source, project):
    source = Path(source)
    manifest = json.loads((source / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1 or manifest.get("skills") != [SKILL] or not manifest.get("sdk_version"):
        raise ValueError("Invalid SDK agent kit manifest")
    skill = source / "skills" / SKILL
    files = sorted(p for p in skill.rglob("*") if p.is_file())
    if not (skill / "SKILL.md").is_file() or not files:
        raise ValueError("Missing SDK skill resources")
    for file in files:
        if file.is_symlink() or not file.resolve().is_relative_to(skill.resolve()):
            raise ValueError(f"Unsafe SDK skill resource: {file}")
    project = Path(project).expanduser().absolute()
    project.mkdir(parents=True, exist_ok=True)
    # The user chooses the project; never follow links inside its agent directory.
    project = project.resolve()
    for directory in (project / ".agents", project / ".agents/skills"):
        _safe_directory(directory)
    target = project / ".agents/skills" / SKILL
    target.mkdir()  # Exclusive: even an empty existing skill must be preserved.
    for file in files:
        output = target / file.relative_to(skill)
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("xb") as stream:
            stream.write(file.read_bytes())
    with (target / "manifest.json").open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(manifest, indent=2) + "\n")
    return target


def main(argv=None):
    parser = argparse.ArgumentParser(prog="pq-cp-abe agent-kit", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("export", help="Create a project-local skill; refuse an existing skill")
    export.add_argument("project", type=Path)
    args = parser.parse_args(argv)
    installed = Path(__file__).with_name("pq_cp_abe") / "_agent_kit"
    try:
        if (installed / "manifest.json").is_file():
            target = export_kit(installed, args.project)
        else:
            root = Path(__file__).resolve().parents[2]
            version = (root / os.environ.get("VERSION_FILE", "VERSION")).read_text(encoding="utf-8").strip()
            with tempfile.TemporaryDirectory(prefix="pqabe-agent-kit-") as directory:
                stage_kit(root / "agent-kit", Path(directory), version)
                target = export_kit(Path(directory), args.project)
    except (OSError, ValueError) as error:
        parser.exit(1, f"agent-kit: {error}\nExisting skills are never overwritten.\n")
    print(f"Exported SDK skill to {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
