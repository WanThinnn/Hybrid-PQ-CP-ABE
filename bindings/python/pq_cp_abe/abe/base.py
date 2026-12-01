# SPDX-License-Identifier: Apache-2.0
"""Common CP-ABE contract. Scheme objects own configuration, not keys."""
from abc import ABC, abstractmethod
from ..api import functional as api
from ..models import AuthorityKeys, AuthoritySigningKeys, MlDsaParameterSet, Scheme
from ..user_profile import DocumentFormat


class BaseCPABE(ABC):
    @property
    @abstractmethod
    def scheme(self) -> Scheme:
        """The immutable scheme selected for this object."""

    @abstractmethod
    def setup(self) -> AuthorityKeys:
        """Create an authority's public and master secret keys."""

    @abstractmethod
    def keygen(self, master_secret_key: bytes, attributes: str) -> bytes:
        """Issue a user secret key (stateless, like the functional buffer API)."""

    @abstractmethod
    def encrypt(self, public_key: bytes, plaintext: bytes, policy: str, *,
                aes_key_bits: int | None = None) -> bytes:
        """Encrypt arbitrary bytes under a policy."""

    @abstractmethod
    def decrypt(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Decrypt bytes; ciphertexts carry their native scheme identifier."""

    def generate_secret_key(self, master_secret_key: bytes, attributes: str) -> bytes:
        return self.keygen(master_secret_key, attributes)

    def keygen_with_signing(self, master_secret_key, attributes, *, algorithm=87):
        """Issue an ABE key and a unique signing pair in the calling process.

        Attributes constrain the ABE key only, not the signing key's authority.
        For client-side signing-key generation use UserProfile.create on the client.
        """
        from ..models.user_keys import _native_user_keys
        from ..api.functional import _buffer
        from ..utils.validation import text
        return _native_user_keys("hybrid_cpabe_genkeyBuffer_with_signing",
            (*_buffer(master_secret_key), text(attributes)), algorithm=algorithm, scheme=self.scheme)

    def create_user_keys(self, user_key: bytes, *, algorithm=87):
        """Client: accept an issued ABE buffer and generate the signing pair locally."""
        from ..models.user_keys import UserSigningKeys
        return UserSigningKeys.from_user_key(user_key, algorithm=algorithm)

    def setup_with_signing(self, *, ml_dsa_parameter_set: MlDsaParameterSet | None = None) -> AuthoritySigningKeys:
        return api.setup_with_signing(scheme=self.scheme, ml_dsa_parameter_set=ml_dsa_parameter_set)

    def encrypt_and_sign(self, public_key: bytes, signing_key: bytes, plaintext: bytes, policy: str, *,
                         aes_key_bits: int | None = None,
                         ml_dsa_parameter_set: MlDsaParameterSet | None = None) -> bytes:
        return api.encrypt_and_sign(public_key, signing_key, plaintext, policy, scheme=self.scheme,
                                    aes_key_bits=aes_key_bits, ml_dsa_parameter_set=ml_dsa_parameter_set)

    def decrypt_and_verify(self, secret_key: bytes, verification_key: bytes, ciphertext: bytes) -> bytes:
        return api.decrypt_and_verify(secret_key, verification_key, ciphertext)

    def encrypt_and_sign_document(self, public_key, document, policy, *, signer,
                                  certificate, format=DocumentFormat.PDF, chain=(), aes_key_bits=256):
        """Embed a signature then encrypt with this object's scheme; owns no keys."""
        from ..signatures import SignatureKey
        if not isinstance(signer, SignatureKey):
            raise TypeError("signer must be a SignatureKey")
        return signer.encrypt_and_sign_document(document, certificate, public_key, policy,
            format=format, chain=chain, scheme=self.scheme, aes_key_bits=aes_key_bits)

    def decrypt_and_verify_document(self, secret_key, ciphertext, *, expected_certificate,
                                     format=DocumentFormat.PDF, index=0, at=None, require_current_revision=True):
        """Return the embedded signed document only after verification succeeds."""
        from ..signatures import decrypt_and_verify_document
        return decrypt_and_verify_document(secret_key, ciphertext, expected_certificate,
            format=format, index=index, at=at, require_current_revision=require_current_revision)

    def countersign_document(self, public_key, secret_key, ciphertext, policy, *, signer,
                             user_certificate, server_certificate, format=DocumentFormat.PDF, chain=(),
                             aes_key_bits=256, at=None):
        """Trusted server only: decrypt, verify, append agency signature, re-encrypt."""
        from ..signatures import SignatureKey
        if not isinstance(signer, SignatureKey):
            raise TypeError("signer must be a SignatureKey")
        return signer.countersign_document(ciphertext, user_certificate, server_certificate,
            secret_key, public_key, policy, format=format, chain=chain, scheme=self.scheme,
            aes_key_bits=aes_key_bits, at=at)

    def update_legacy_ciphertext(self, ciphertext, secret_key, old_verification_key, *,
                                 signer, certificate, format=DocumentFormat.PDF):
        """Verify a legacy payload and create a new embedded signature; return document."""
        from ..signatures import SignatureKey
        if not isinstance(signer, SignatureKey):
            raise TypeError("signer must be a SignatureKey")
        return signer.update_legacy_ciphertext(ciphertext, secret_key, old_verification_key,
                                               certificate, format=format)

    def encrypt_and_sign_document_file(self, public_key_file, document_file, policy, output_file,
                                       *, signer, certificate_file, format=DocumentFormat.PDF, aes_key_bits=256):
        from ..signatures import SignatureKey
        if not isinstance(signer, SignatureKey):
            raise TypeError("signer must be a SignatureKey")
        return signer.encrypt_and_sign_file(public_key_file, certificate_file, document_file,
            policy, output_file, format=format, scheme=self.scheme, aes_key_bits=aes_key_bits)

    def decrypt_and_verify_document_file(self, private_key_file, ciphertext_file, output_file,
                                         *, certificate_file, format=DocumentFormat.PDF, index=0, at=None,
                                         require_current_revision=True):
        from ..signatures import decrypt_and_verify_document_file
        return decrypt_and_verify_document_file(private_key_file, certificate_file,
            ciphertext_file, output_file, format=format, index=index, at=at,
            require_current_revision=require_current_revision)


class _FunctionalCPABE(BaseCPABE):
    """Shared implementation used by the concrete native scheme adapters."""
    _scheme: Scheme

    @property
    def scheme(self) -> Scheme:
        return self._scheme

    def setup(self) -> AuthorityKeys:
        return api.setup(scheme=self.scheme)

    def keygen(self, master_secret_key: bytes, attributes: str) -> bytes:
        return api.generate_secret_key(master_secret_key, attributes, scheme=self.scheme)

    def encrypt(self, public_key: bytes, plaintext: bytes, policy: str, *,
                aes_key_bits: int | None = None) -> bytes:
        return api.encrypt(public_key, plaintext, policy, scheme=self.scheme, aes_key_bits=aes_key_bits)

    def decrypt(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        return api.decrypt(secret_key, ciphertext)
