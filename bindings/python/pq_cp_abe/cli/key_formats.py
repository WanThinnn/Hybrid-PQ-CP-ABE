# SPDX-License-Identifier: Apache-2.0
"""Offline container/CRL commands shared with the native and JavaScript CLIs."""
from pathlib import Path
import os
from ..signatures import (SignatureKey, RevocationStatus, check_certificate_crl,
                          verify_certificate_chain_with_crls)
from ..signatures.formats import encode_certificates

POSITIONS = {
    "signature_export_pkcs8": ("private-key", "output.der"),
    "signature_import_pkcs8": ("input.der", "private-key"),
    "signature_export_pkcs12": ("private-key", "certificate", "output.p12"),
    "signature_import_pkcs12": ("input.p12", "private-key", "certificate", "chain.der"),
    "certificate_check_crl": ("certificate", "issuer", "crl"),
    "certificate_verify_chain_crls": ("leaf", "anchor"),
}


def _read(path, limit=16 * 1024 * 1024):
    with Path(path).open("rb") as source:
        value = source.read(limit + 1)
    if len(value) > limit:
        raise ValueError(f"Input exceeds size limit: {path}")
    return value


def _write(outputs):
    created = []
    handles = []
    try:
        for path, payload in outputs:
            target = Path(path)
            # Exclusive creation also protects against input/output aliasing.
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            created.append(target)
            handle = os.fdopen(descriptor, "wb")
            handles.append(handle)
            handle.write(payload)
            handle.close()
    except BaseException:
        for handle in handles:
            handle.close()
        for target in created:
            target.unlink(missing_ok=True)
        raise
    for path, _ in outputs:
        print(f"Wrote {path}")


def _read_password_file(path):
    """Read only the first line; preserve all bytes except its LF/CRLF ending."""
    with Path(path).open("rb") as source:
        password = source.readline(1026)
    if password.endswith(b"\n"):
        password = password[:-1]
        if password.endswith(b"\r"):
            password = password[:-1]
    if len(password) > 1024:
        raise ValueError("Password exceeds 1024 bytes")
    return password


def run(command, args, options):
    is_crl = command.startswith("certificate_")
    is_p12 = command.endswith("pkcs12")
    mac_iterations = getattr(options, "mac_iterations", None)
    if mac_iterations is not None and (command != "signature_export_pkcs12" or not 1 <= mac_iterations <= 1000000):
        raise ValueError("--mac-iterations requires PFX export and a value in 1..1000000")
    if options.password_file is not None and is_crl:
        raise ValueError("--password-file is not valid for CRL commands")
    if options.at is not None and not is_crl:
        raise ValueError("--at is only valid for verification")
    if options.intermediate and command not in ("signature_export_pkcs12", "certificate_verify_chain_crls"):
        raise ValueError("--intermediate is not valid for this command")
    if options.crl and command != "certificate_verify_chain_crls":
        raise ValueError("--crl is not valid for this command")
    if len(options.intermediate) > 16 or len(options.crl) > 17:
        raise ValueError("Too many certificate/CRL files")
    if is_p12 and options.password_file is None:
        raise ValueError("PKCS#12 requires --password-file (empty file allowed)")
    password = None if options.password_file is None else _read_password_file(options.password_file)
    if is_crl:
        leaf, issuer = _read(args[0]), _read(args[1])
        if command == "certificate_check_crl":
            status = check_certificate_crl(leaf, issuer, _read(args[2]), at=options.at)
        else:
            intermediates = tuple(_read(path) for path in options.intermediate)
            crls = tuple(b"" if path == "-" else _read(path) for path in options.crl)
            status = verify_certificate_chain_with_crls(leaf, issuer, intermediates=intermediates, crls=crls, at=options.at)
        print(f"Revocation status: {status.name}")
        return 0 if status == RevocationStatus.GOOD else 3 if status == RevocationStatus.REVOKED else 2
    if command == "signature_import_pkcs12":
        with SignatureKey.from_pkcs12(_read(args[0]), password=password) as identity:
            _write([(args[1], identity.key.export()), (args[2], identity.certificate),
                    (args[3], encode_certificates(identity.certificates))])
    elif command == "signature_import_pkcs8":
        with SignatureKey.from_pkcs8(_read(args[0]), password=password or b"") as key:
            _write([(args[1], key.export())])
    else:
        with SignatureKey.from_encoded(_read(args[0], 16384)) as key:
            if command == "signature_export_pkcs8":
                _write([(args[1], key.export_pkcs8(password=password))])
            else:
                chain = tuple(_read(path) for path in options.intermediate)
                _write([(args[2], key.export_pkcs12(_read(args[1]), password=password, certificates=chain,
                    mac_iterations=600000 if mac_iterations is None else mac_iterations))])
    return 0
