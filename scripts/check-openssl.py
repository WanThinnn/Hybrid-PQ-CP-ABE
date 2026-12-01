# SPDX-License-Identifier: Apache-2.0
"""Detect the optional OpenSSL CLI used by PFX interoperability tests."""
import os
import shutil
import subprocess
import sys


def probe_openssl():
    executable = shutil.which("openssl")
    if not executable:
        return None, "OpenSSL executable was not found on PATH"
    try:
        def query(*arguments):
            result = subprocess.run([executable, *arguments], capture_output=True,
                                    text=True, errors="replace", timeout=15)
            if result.returncode:
                raise ValueError(f"openssl {' '.join(arguments)} exited with {result.returncode}")
            return result.stdout + result.stderr
        version = query("version").strip()
        if "-pbmac1_pbkdf2" not in query("pkcs12", "-help"):
            return None, f"{version} does not support PBMAC1"
        if "ML-DSA-65" not in query("list", "-signature-algorithms").upper():
            return None, f"{version} does not provide ML-DSA-65"
        return executable, version
    except (OSError, subprocess.TimeoutExpired, ValueError) as error:
        return None, f"OpenSSL probe failed: {error}"


def require_openssl():
    return os.environ.get("HCPABE_REQUIRE_OPENSSL_TESTS") == "1"


def report_openssl(executable, detail):
    if executable:
        print(f"[OK] OpenSSL interoperability: {detail} ({executable})")
    else:
        print(f"[SKIP] OpenSSL interoperability: {detail}. "
              "SDK/RFC tests remain enabled; OpenSSL interoperability is not tested.")


if __name__ == "__main__":
    executable, detail = probe_openssl()
    report_openssl(executable, detail)
    if not executable and require_openssl():
        print("[ERROR] HCPABE_REQUIRE_OPENSSL_TESTS=1 requires OpenSSL interoperability tests.", file=sys.stderr)
        sys.exit(1)
