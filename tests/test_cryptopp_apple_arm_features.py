# SPDX-License-Identifier: Apache-2.0
"""Regression guard for the Crypto++ 8.9.0 Apple arm64 CPU-dispatch backport.

This checks the vendored source. Actual hardware acceleration still needs a
native macOS arm64 build and runtime validation.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "vendor/cryptopp/src/core/cpu.cpp"


class AppleArmDetection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text(encoding="utf-8")

    def arm_query(self, name):
        marker = f"inline bool CPU_Query{name}()"
        start = self.source.index(marker)
        end = self.source.find("\ninline bool ", start + len(marker))
        if end < 0:
            end = len(self.source)
        body = self.source[start:end]
        match = re.search(
            r"#elif defined\(__APPLE__\) && defined\(__aarch64__\)(.*?)"
            r"(?:#elif|#endif)", body, re.S
        )
        self.assertIsNotNone(match, name)
        return match.group(1)

    def test_no_chip_name_based_cpu_dispatch(self):
        self.assertNotIn('brand == "Apple M1"', self.source)
        self.assertNotIn("IsAppleMachineARMv82()", self.source)
        self.assertIn("sysctlbyname(name, &value, &size, NULL, 0)", self.source)
        self.assertIn("size == sizeof(value) && value != 0", self.source)

    def test_legacy_powerpc_machine_detection_is_preserved(self):
        self.assertRegex(
            self.source,
            r"(?s)#if defined\(__APPLE__\).*?#if defined\(__POWERPC__\)"
            r".*?class AppleMachineInfo.*?void GetAppleMachineInfo"
            r".*?#endif  // __POWERPC__"
        )
        self.assertIn("GetAppleMachineInfo(unused, unused, arch);", self.source)
        self.assertIn("return arch == AppleMachineInfo::PowerMac;", self.source)
        self.assertIn("#if defined(__aarch64__)", self.source)

    def test_optional_isa_uses_sysctl(self):
        for name, keys in {
            "CRC32": ("hw.optional.armv8_crc32",),
            "SHA3": ("hw.optional.arm.FEAT_SHA3", "hw.optional.armv8_2_sha3"),
            "SHA512": ("hw.optional.arm.FEAT_SHA512", "hw.optional.armv8_2_sha512"),
        }.items():
            with self.subTest(feature=name):
                arm = self.arm_query(name)
                for key in keys:
                    self.assertIn(f'IsAppleFeaturePresent("{key}")', arm)

    def test_common_apple_arm64_crypto_features_remain_enabled(self):
        for name in ("PMULL", "AES", "SHA1", "SHA256"):
            with self.subTest(feature=name):
                self.assertIn("return true;", self.arm_query(name))


if __name__ == "__main__":
    unittest.main()
