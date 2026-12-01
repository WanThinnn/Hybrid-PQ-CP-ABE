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

    @classmethod
    def from_user_key(cls, user_key: bytes, *, algorithm=87):
        """Client: generate a local signer from an issued ABE buffer; no master key."""
        from ..api.functional import _buffer
        return _native_user_keys("hybrid_cpabe_createUserKeysBuffer_with_signing",
                                 _buffer(user_key), algorithm=algorithm)

    @property
    def public_key(self) -> bytes:
        return self.signer.public_key

    def close(self):
        self.signer.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def _native_user_keys(name, inputs, *, algorithm, scheme=None):
    import ctypes as c
    from .._native import get_function
    from ..signatures import SignatureKey
    from ..user_profile import SignatureAlgorithm
    from ..utils.errors import check_status
    algorithm = SignatureAlgorithm(algorithm)
    secret, public = c.POINTER(c.c_ubyte)(), c.POINTER(c.c_ubyte)()
    secret_len, public_len, handle = c.c_size_t(), c.c_size_t(), c.c_void_p()
    signer = None
    tail = (int(algorithm),) if scheme is None else (int(scheme), int(algorithm))
    try:
        check_status(get_function(name)(*inputs, c.byref(secret), c.byref(secret_len),
            c.byref(public), c.byref(public_len), c.byref(handle), *tail), name)
        abe = c.string_at(secret, secret_len.value)
        signer = SignatureKey(handle, c.string_at(public, public_len.value), algorithm)
        handle = c.c_void_p()  # Owned by the SignatureKey finalizer from here.
        return UserSigningKeys(abe, signer)
    except BaseException:
        if signer is not None:
            signer.close()
        raise
    finally:
        if secret:
            c.memset(secret, 0, secret_len.value)
            get_function("freeBuffer")(secret)
        if public:
            get_function("freeBuffer")(public)
        if handle.value:
            get_function("digital_signature_key_free")(handle)
