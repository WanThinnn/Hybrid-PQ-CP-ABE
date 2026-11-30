# SPDX-License-Identifier: Apache-2.0
"""A local user's ABE decryption key and independent signing keypair."""
import ctypes
from enum import IntEnum
from os import fspath
from threading import RLock
import weakref

from ._native import get_function
from .api.functional import _buffer, _outputs
from .utils.errors import check_status
from .utils.validation import text


class SignatureAlgorithm(IntEnum):
    ML_DSA_44_ED25519 = 0
    ML_DSA_65_ED25519 = 1
    ML_DSA_87_ED448 = 2
    ML_DSA_87_ECDSA_P384 = 3
    ML_DSA_44 = 44
    ML_DSA_65 = 65
    ML_DSA_87 = 87


class UserProfile:
    """Load a profile once; close it explicitly or use a with statement.

    Secret files rely on filesystem protection, with no extra wrapping key.
    This API signs bytes; it does not yet embed signatures in PDF or certify
    identity. A server's verification key must be supplied separately.
    """

    def __init__(self, directory):
        self._lock = RLock()
        self._handle = ctypes.c_void_p()
        free = get_function("user_profile_free")
        check_status(get_function("user_profile_load")(text(fspath(directory)), ctypes.byref(self._handle)),
                     "user_profile_load")
        self._finalizer = weakref.finalize(self, free, self._handle)

    @classmethod
    def create(cls, directory, abe_user_key: bytes, algorithm=SignatureAlgorithm.ML_DSA_87):
        """Create a NEW directory and a fresh USER signing keypair.

        abe_user_key is the buffer from generate_secret_key, not the master key
        and not the contents of an encoded key file. Existing paths are refused.
        """
        check_status(get_function("user_profile_create")(text(fspath(directory)), *_buffer(abe_user_key),
                     int(SignatureAlgorithm(algorithm))), "user_profile_create")
        return cls(directory)

    def _require_open(self):
        if not self._finalizer.alive:
            raise ValueError("UserProfile is closed")

    @property
    def public_key(self) -> bytes:
        with self._lock:
            self._require_open()
            algorithm = ctypes.c_int()
            return _outputs("user_profile_public_key", self._handle, ctypes.byref(algorithm))

    @property
    def algorithm(self) -> SignatureAlgorithm:
        with self._lock:
            self._require_open()
            algorithm = ctypes.c_int()
            _outputs("user_profile_public_key", self._handle, ctypes.byref(algorithm))
            return SignatureAlgorithm(algorithm.value)

    def sign(self, message: bytes, *, context: bytes = b"") -> bytes:
        with self._lock:
            self._require_open()
            return _outputs("user_profile_sign", self._handle, *_buffer(message), *_buffer(context))

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Decrypt an ABE envelope; no signature verification or PDF processing."""
        with self._lock:
            self._require_open()
            return _outputs("user_profile_decrypt", self._handle, *_buffer(ciphertext))

    def decrypt_and_verify(self, ciphertext: bytes, server_public_key: bytes) -> bytes:
        """Verify the EXISTING signed ABE payload using the server public key.

        This is not the future verify-ciphertext-before-decryption protocol.
        """
        with self._lock:
            self._require_open()
            return _outputs("user_profile_decrypt_and_verify", self._handle, *_buffer(server_public_key),
                            *_buffer(ciphertext))

    def close(self):
        with self._lock:
            self._finalizer()

    def __enter__(self):
        with self._lock:
            self._require_open()
        return self

    def __exit__(self, *_):
        self.close()
