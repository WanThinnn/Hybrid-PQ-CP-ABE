# SPDX-License-Identifier: Apache-2.0
"""Focused RFC 9879 and real OpenSSL interoperability, not SDK-only round trips."""
import base64
import importlib.util
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("openssl_check", ROOT / "scripts/check-openssl.py")
openssl_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(openssl_check)


def nodes(encoded):
    result, offset = [], 0
    while offset < len(encoded):
        start = offset
        tag, length = encoded[offset:offset + 2]
        offset += 2
        if length & 128:
            count = length & 127
            length = int.from_bytes(encoded[offset:offset + count], "big")
            offset += count
        end = offset + length
        assert end <= len(encoded)
        result.append((tag, encoded[offset:end], encoded[start:end]))
        offset = end
    return result


def sequence(encoded):
    values = nodes(encoded)
    assert len(values) == 1 and values[0][0] == 0x30
    return nodes(values[0][1])


def der(tag, body):
    size = len(body)
    length = bytes([size]) if size < 128 else bytes([128 | ((size.bit_length() + 7) // 8)]) + size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag]) + length + body


def inspect_export(encoded, password, expected_iterations):
    pfx = sequence(encoded)
    ci = sequence(pfx[1][2])
    safe = nodes(ci[1][1])[0][1]
    mac_data = sequence(pfx[2][2])
    digest_info = sequence(mac_data[0][2])
    alg = sequence(digest_info[0][2])
    assert alg[0][1].hex() == "2a864886f70d01050e"  # id-PBMAC1
    parameters = sequence(alg[1][2])
    kdf = sequence(parameters[0][2])
    assert kdf[0][1].hex() == "2a864886f70d01050c"  # id-PBKDF2
    params = sequence(kdf[1][2])
    salt = params[0][1]
    iterations = int.from_bytes(params[1][1], "big")
    assert len(salt) == 32 and iterations == expected_iterations
    assert int.from_bytes(params[2][1], "big") == 32
    assert sequence(params[3][2])[0][1].hex() == "2a864886f70d0209"
    assert sequence(parameters[1][2])[0][1].hex() == "2a864886f70d0209"
    key = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, dklen=32)
    assert hmac.compare_digest(hmac.new(key, safe, "sha256").digest(), digest_info[1][1])
    # Private-key PBES2 encryption is unchanged: PBKDF2 uses 210000 iterations.
    safe_ci = sequence(safe)[0]
    safe_content = nodes(sequence(safe_ci[2])[1][1])[0][1]
    key_bag = sequence(safe_content)[0]
    protected = sequence(sequence(key_bag[2])[1][1])
    pbes2 = sequence(protected[0][2])
    assert pbes2[0][1].hex() == "2a864886f70d01050d"
    encryption_params = sequence(pbes2[1][2])
    encryption_kdf = sequence(encryption_params[0][2])
    assert int.from_bytes(sequence(encryption_kdf[1][2])[1][1], "big") == 210000
    return pfx, mac_data, digest_info, alg, parameters, kdf, params


def main():
    helper = Path(sys.argv[1]).resolve()
    env = dict(os.environ)
    env["PATH"] = str(ROOT / "build/deps/windows/lib/circl") + os.pathsep + env.get("PATH", "")
    count = 0
    def run(*args, success=True):
        nonlocal count
        result = subprocess.run([str(arg) for arg in args], env=env, capture_output=True, timeout=90)
        count += 1
        if (result.returncode == 0) != success:
            raise AssertionError(f"Unexpected exit {result.returncode}: {args}\n{result.stdout.decode(errors='replace')}\n{result.stderr.decode(errors='replace')}")
        return result.stdout + result.stderr

    openssl, detail = openssl_check.probe_openssl()
    openssl_check.report_openssl(openssl, detail)
    if not openssl and openssl_check.require_openssl():
        raise RuntimeError("HCPABE_REQUIRE_OPENSSL_TESTS=1 requires OpenSSL interoperability tests")
    with TemporaryDirectory(prefix="pbmac1-") as directory:
        root = Path(directory)
        password_file = root / "password"
        password_file.write_bytes(b"1234")
        manifest = json.loads((ROOT / "tests/fixtures/rfc9879/manifest.json").read_text())
        for index in range(1, 7):
            name = f"a{index}.b64"
            data = base64.b64decode((ROOT / "tests/fixtures/rfc9879" / name).read_bytes())
            assert hashlib.sha256(data).hexdigest() == manifest[name]["sha256"]
            fixture = root / f"a{index}.p12"
            fixture.write_bytes(data)
            run(helper, "verify-mac", fixture, password_file, success=index == 1)
            if index == 1 and openssl:
                run(openssl, "pkcs12", "-in", fixture, "-info", "-noout", "-passin", f"file:{password_file}")
        print("PASS RFC Appendix A: A.1 verified; unsupported A.2/A.3 and invalid A.4/A.5/A.6 rejected")

        for label, password in [("ascii", b"interop"), ("unicode", "p\u00e4ss-\U0001f512".encode("utf-8"))]:
            password_file.write_bytes(password)
            out = root / label
            run(helper, "export", out, password_file)
            data = (out / "sdk.p12").read_bytes()
            pfx, mac_data, digest_info, alg, parameters, kdf, params = inspect_export(data, password, 600000)
            inspect_export((out / "sdk-custom.p12").read_bytes(), password, 700000)
            if openssl:
                for filename in ("sdk.p12", "sdk-custom.p12"):
                    info = run(openssl, "pkcs12", "-in", out / filename, "-info", "-noout", "-passin", f"file:{password_file}")
                    assert b"PBMAC1" in info.upper()
                    print(f"PASS OpenSSL verified SDK {label}/{filename}: PBMAC1")
                run(openssl, "pkey", "-inform", "DER", "-in", out / "key.der", "-out", out / "key.pem")
                public = run(openssl, "pkey", "-in", out / "key.pem", "-pubout", "-outform", "DER")
                run(openssl, "x509", "-inform", "DER", "-in", out / "cert.der", "-out", out / "cert.pem")
                for kind, options in [("pbmac1", ["-pbmac1_pbkdf2", "-pbmac1_pbkdf2_md", "SHA256"]),
                                      ("legacy-sha256", []), ("legacy-sha1", ["-macalg", "SHA1"])]:
                    p12 = out / f"openssl-{kind}.p12"
                    run(openssl, "pkcs12", "-export", "-inkey", out / "key.pem", "-in", out / "cert.pem", "-out", p12,
                        "-passout", f"file:{password_file}", *options)
                    restored = out / f"restored-{kind}"
                    run(helper, "import", p12, password_file, restored)
                    assert (restored / "cert.der").read_bytes() == (out / "cert.der").read_bytes()
                    restored_public = run(openssl, "pkey", "-inform", "DER", "-in", restored / "key.der", "-pubout", "-outform", "DER")
                    assert restored_public == public
            # The outer fields are ignored for PBMAC1, even when incompatible with legacy KDF policy.
            ignored = der(0x30, b"".join(v[2] for v in pfx[:2]) + der(0x30, mac_data[0][2] + der(4, b"") + der(2, b"\0")))
            ignored_file = out / "ignored-outer.p12"
            ignored_file.write_bytes(ignored)
            run(helper, "verify-mac", ignored_file, password_file)
            run(helper, "import", ignored_file, password_file, out / "ignored-import")
            changed = bytearray(data); changed[100] ^= 1
            (out / "tampered.p12").write_bytes(changed)
            run(helper, "import", out / "tampered.p12", password_file, out / "tampered-import", success=False)
            # Missing keyLength must fail even if all other inputs are valid.
            missing = der(0x30, b"".join(v[2] for i, v in enumerate(params) if i != 2))
            changed_kdf = der(0x30, kdf[0][2] + missing)
            changed_alg = der(0x30, alg[0][2] + der(0x30, changed_kdf + parameters[1][2]))
            changed_mac = der(0x30, der(0x30, changed_alg + digest_info[1][2]) + b"".join(v[2] for v in mac_data[1:]))
            (out / "missing-length.p12").write_bytes(der(0x30, b"".join(v[2] for v in pfx[:2]) + changed_mac))
            run(helper, "verify-mac", out / "missing-length.p12", password_file, success=False)
            bad_derivations = {
                "zero-iterations": [params[0][2], der(2, b"\0"), params[2][2], params[3][2]],
                "excessive-iterations": [params[0][2], der(2, (1000001).to_bytes(3, "big")), params[2][2], params[3][2]],
                "short-key": [params[0][2], params[1][2], der(2, b"\x10"), params[3][2]],
                "short-salt": [der(4, b"x"), params[1][2], params[2][2], params[3][2]],
                "missing-prf": [params[0][2], params[1][2], params[2][2]],
                "sha1-prf": [params[0][2], params[1][2], params[2][2],
                             der(0x30, der(6, bytes.fromhex("2a864886f70d0207")) + der(5, b""))],
            }
            for name, fields in bad_derivations.items():
                malformed_kdf = der(0x30, kdf[0][2] + der(0x30, b"".join(fields)))
                malformed_alg = der(0x30, alg[0][2] + der(0x30, malformed_kdf + parameters[1][2]))
                malformed_mac = der(0x30, der(0x30, malformed_alg + digest_info[1][2]) + b"".join(v[2] for v in mac_data[1:]))
                path = out / f"{name}.p12"
                path.write_bytes(der(0x30, b"".join(v[2] for v in pfx[:2]) + malformed_mac))
                run(helper, "verify-mac", path, password_file, success=False)
            for name, malformed in [("truncated", data[:-1]), ("trailing-data", data + b"\0")]:
                path = out / f"{name}.p12"
                path.write_bytes(malformed)
                run(helper, "verify-mac", path, password_file, success=False)
            password_file.write_bytes(b"wrong")
            run(helper, "import", out / "sdk.p12", password_file, out / "wrong-import", success=False)
            password_file.write_bytes(b"\xef\xbb\xbfsecret")
            run(helper, "export", root / f"bom-{label}", password_file, success=False)
        status = "passed" if openssl else "SKIPPED"
        print(f"PASS {count} subprocess checks: SDK PFX, RFC vectors, Unicode and rejection cases; OpenSSL interoperability: {status}")


if __name__ == "__main__":
    main()
