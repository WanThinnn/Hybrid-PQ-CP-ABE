# SPDX-License-Identifier: Apache-2.0
"""End-to-end native CLI coverage for embedded signatures and ciphertext envelopes."""
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "vendor" / "pqc-underskrift" / "tests" / "fixtures" / "sample.pdf"
CONFIG = ROOT / "scripts" / "covercrypt-demo.json"
ATTRIBUTES = "Department::IT && Level::ADMIN"


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_signature_cli_native.py <pq-cp-abe executable>")
    executable = Path(sys.argv[1]).resolve()
    if not executable.is_file():
        raise SystemExit(f"missing executable: {executable}")

    with TemporaryDirectory() as directory:
        work = Path(directory)
        env = dict(os.environ, HCPABE_COVERCRYPT_CONFIG=str(CONFIG), HCPABE_COVERCRYPT_MODE="hybridized")

        def call(*args):
            result = subprocess.run([str(executable), *args], cwd=work, env=env,
                                    capture_output=True, text=True, timeout=90)
            if result.returncode:
                raise AssertionError(f"{' '.join(args)}\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")
            return result

        (work / "sample.pdf").write_bytes(SAMPLE.read_bytes())
        call("setup", "--scheme", "covercrypt", "demo")
        call("genkey", "--scheme", "covercrypt", "demo_msk.key", ATTRIBUTES, "user.key")

        call("signature_keygen", "mldsa65-ed25519", "doc-signing.key", "doc-signing.pub")
        call("signature_csr", "doc-signing.key", "CN=CLI Test", "doc.csr")
        call("signature_cert", "--valid-days", "2", "doc-signing.key", "CN=CLI Test", "doc.der")
        (work / "password-plain.txt").write_bytes(b"  example-password \t")
        for index, ending in enumerate((b"\n", b"\r\n", b"\nignored second line")):
            (work / "password-lines.txt").write_bytes(b"  example-password \t" + ending)
            call("signature_export_pkcs8", "doc-signing.key", f"protected-{index}.der",
                 "--password-file", "password-lines.txt")
            call("signature_import_pkcs8", f"protected-{index}.der", f"restored-{index}.key",
                 "--password-file", "password-plain.txt")
            assert (work / f"restored-{index}.key").read_bytes() == (work / "doc-signing.key").read_bytes()
            call("signature_export_pkcs12", "doc-signing.key", "doc.der", f"identity-{index}.p12",
                 "--password-file", "password-lines.txt")
            call("signature_import_pkcs12", f"identity-{index}.p12", f"pfx-{index}.key",
                 f"pfx-{index}.der", f"chain-{index}.der", "--password-file", "password-plain.txt")
            assert (work / f"pfx-{index}.key").read_bytes() == (work / "doc-signing.key").read_bytes()
        call("document_sign", "doc-signing.key", "doc.der", "sample.pdf", "signed.pdf")
        assert "Signature valid:" in call("document_verify", "doc.der", "signed.pdf").stdout

        call("document_encrypt", "--scheme", "covercrypt", "demo_pk.key", "doc-signing.key",
             "doc.der", "sample.pdf", ATTRIBUTES, "document.ct")
        call("document_decrypt", "user.key", "doc.der", "document.ct", "document.pdf")
        assert (work / "document.pdf").read_bytes().startswith(b"%PDF-")

        call("ciphertext_sign", "--metadata", "request-1", "doc-signing.key", "document.ct", "document.env")
        call("ciphertext_verify", "--metadata", "request-1", "mldsa65-ed25519", "doc-signing.pub",
             "document.env", "document-recovered.ct")
        assert (work / "document-recovered.ct").read_bytes() == (work / "document.ct").read_bytes()

    print("PASS native CLI: embedded document signatures, ABE workflow and ciphertext envelope")


if __name__ == "__main__":
    main()
