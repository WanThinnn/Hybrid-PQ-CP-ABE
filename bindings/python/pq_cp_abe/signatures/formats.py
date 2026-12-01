# SPDX-License-Identifier: Apache-2.0
"""Offline key containers and CRL result types."""
from __future__ import annotations
from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .core import SignatureKey


class RevocationStatus(IntEnum):
    UNKNOWN = 0
    GOOD = 1
    REVOKED = 2


@dataclass(frozen=True)
class Pkcs12Identity:
    """One owned signing key, its leaf, and additional certs in bag order.

    Certificates are not implicitly trusted or reordered into a path.
    """
    key: SignatureKey
    certificate: bytes
    certificates: tuple[bytes, ...]

    def close(self):
        self.key.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def split_certificates(encoded):
    """Decode the bounded DER SEQUENCE OF Certificate returned by native code."""
    def node(offset, end):
        if offset + 2 > end or encoded[offset] != 0x30:
            raise ValueError("Invalid native certificate sequence")
        start = offset
        length = encoded[offset + 1]
        offset += 2
        if length & 0x80:
            count = length & 0x7f
            if not 1 <= count <= 4 or offset + count > end or encoded[offset] == 0:
                raise ValueError("Invalid DER length")
            length = int.from_bytes(encoded[offset:offset + count], "big")
            offset += count
            if length < 128:
                raise ValueError("Noncanonical DER length")
        if offset + length > end:
            raise ValueError("Truncated DER certificate")
        return start, offset, offset + length

    _, offset, end = node(0, len(encoded))
    if end != len(encoded):
        raise ValueError("Trailing DER certificate bytes")
    result = []
    while offset < end:
        start, _, offset = node(offset, end)
        result.append(encoded[start:offset])
        if len(result) > 16:
            raise ValueError("Too many certificates")
    return tuple(result)


def encode_certificates(certificates):
    """Encode public certificates as DER SEQUENCE OF Certificate for CLI output."""
    body = b"".join(certificates)
    length = len(body)
    if length < 128:
        prefix = bytes([length])
    else:
        count = (length.bit_length() + 7) // 8
        prefix = bytes([0x80 | count]) + length.to_bytes(count, "big")
    return b"\x30" + prefix + body
