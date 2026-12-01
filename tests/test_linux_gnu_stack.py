"""Regression coverage for Linux assembly objects missing .note.GNU-stack."""

import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FIXER = ROOT / "scripts" / "fix-linux-gnu-stack.py"


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64",
                     "GNU-stack test requires Linux x86_64")
class LinuxGnuStackTest(unittest.TestCase):
    def test_rust_psm_archive_has_nonexec_stack_note(self):
        for tool in ("gcc", "ar", "gcc-ar", "gcc-ranlib", "objcopy", "readelf", "nm"):
            if not shutil.which(tool):
                self.skipTest(f"{tool} unavailable")

        with tempfile.TemporaryDirectory(prefix="hcpabe-gnu-stack-test-") as directory:
            directory = Path(directory)
            assembly = directory / "psm.s"
            assembly.write_text(
                ".text\n.globl rust_psm_stack_pointer\n"
                ".type rust_psm_stack_pointer,@function\n"
                "rust_psm_stack_pointer:\n xorl %eax,%eax\n ret\n"
            )
            member = directory / "test-psm-x86_64.o"
            archive = directory / "libtest-psm.a"
            client = directory / "main.c"
            executable = directory / "main"
            client.write_text(
                "extern int rust_psm_stack_pointer(void);\n"
                "int main(void) { return rust_psm_stack_pointer(); }\n"
            )
            subprocess.run(["gcc", "-c", str(assembly), "-o", str(member)], check=True)
            subprocess.run(["ar", "rcs", str(archive), str(member)], check=True)
            subprocess.run([sys.executable, str(FIXER), str(archive)], check=True)
            # Applying the normalizer twice must not duplicate archive members.
            subprocess.run([sys.executable, str(FIXER), str(archive)], check=True)
            subprocess.run(["gcc", str(client), str(archive), "-o", str(executable)],
                           check=True)
            headers = subprocess.check_output(
                ["readelf", "-W", "-l", str(executable)], text=True
            )
            stack = next(line for line in headers.splitlines() if "GNU_STACK" in line)
            self.assertRegex(stack, r"\bRW\s+0x")
            self.assertNotIn("RWE", stack)
            subprocess.run([str(executable)], check=True)
            members = subprocess.check_output(["ar", "t", str(archive)], text=True)
            self.assertEqual(members.splitlines().count(member.name), 1)


if __name__ == "__main__":
    unittest.main()
