# SPDX-License-Identifier: Apache-2.0
"""Per-user ABE credentials with an independently generated signing key."""
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..signatures import SignatureKey


@dataclass(frozen=True)
class UserSigningKeys:
    secret_key: bytes
    signer: "SignatureKey"

    @property
    def public_key(self) -> bytes:
        return self.signer.public_key

    def close(self):
        self.signer.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
