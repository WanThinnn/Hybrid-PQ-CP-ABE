# SPDX-License-Identifier: Apache-2.0
"""Guard the cross-platform, prebuilt-only make tests entry point without builds."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class UnifiedTestTarget(unittest.TestCase):
    def test_security_suite_is_in_the_existing_test_graph(self):
        source = (ROOT / "Makefile").read_text()
        self.assertRegex(source, r"(?m)^tests: test$")
        self.assertRegex(source, r"(?m)^test: test-signature-hardening test-security$")
        self.assertRegex(source, r"(?m)^test-security: test-pfx-interop$")
        self.assertRegex(source, r"(?m)^all:.*\$\(PFX_INTEROP_TEST\)")
        self.assertEqual(len(re.findall(r"(?m)^\$\(PFX_INTEROP_TEST\):", source)), 2)

    def test_test_recipe_does_not_build_or_delegate_to_windows(self):
        source = (ROOT / "Makefile").read_text()
        recipe = re.search(r"(?m)^test-pfx-interop:\n((?:\t[^\n]*\n)+)", source).group(1)
        self.assertIn("scripts/check-build-artifacts.py", recipe)
        self.assertIn("tests/test_pfx_openssl_interop.py", recipe)
        for forbidden in ("cl.exe", "$(CXX)", "$(MAKE)", ".cmd", "mkdir", "clean"):
            self.assertNotIn(forbidden, recipe)


if __name__ == "__main__":
    unittest.main()
