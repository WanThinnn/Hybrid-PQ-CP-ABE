# SPDX-License-Identifier: Apache-2.0
"""PDF/CMS signatures, explicit certificate trust and two server trust modes."""
import ctypes as c
from contextlib import contextmanager
from threading import RLock
import time
import weakref
from os import fspath

from .._native import get_function
from ..api.functional import _buffer, _outputs
from ..models import Scheme
from ..user_profile import SignatureAlgorithm, DocumentFormat
from ..utils.errors import check_status
from ..utils.validation import data, text
from .formats import RevocationStatus, Pkcs12Identity, split_certificates


@contextmanager
def certificate_chain(chain):
    buffers = [data(cert) for cert in chain]
    if any(buffer is None for buffer in buffers):
        raise ValueError("Empty certificate in chain")
    pointers = (c.c_void_p * len(buffers))(*(c.cast(buffer, c.c_void_p) for buffer in buffers))
    lengths = (c.c_size_t * len(buffers))(*(len(cert) for cert in chain))
    yield (pointers if buffers else None, lengths if buffers else None, len(buffers))


def verification_time(value=None):
    value = int(time.time()) if value is None else value
    if not isinstance(value, int) or not 0 <= value < 2**64:
        raise ValueError("verification_time must be nonnegative Unix seconds")
    return value


def verify_signature(message, signature, public_key, algorithm, *, context=b""):
    status = get_function("digital_signature_verify")(int(SignatureAlgorithm(algorithm)), *_buffer(message),
             *_buffer(context), *_buffer(signature), *_buffer(public_key))
    if status == -9:
        return False
    check_status(status, "digital_signature_verify")
    return True


def verify_csr(csr, expected_public_key, algorithm):
    check_status(get_function("signature_csr_verify")(*_buffer(csr),int(SignatureAlgorithm(algorithm)),
                 *_buffer(expected_public_key)),"signature_csr_verify")


def verify_pdf(pdf, expected_certificate, *, index=0, at=None, require_current_revision=True):
    return verify_document(pdf,expected_certificate,format=DocumentFormat.PDF,index=index,at=at,
                           require_current_revision=require_current_revision)


def verify_document(document, expected_certificate, *, format=DocumentFormat.PDF,index=0,at=None,require_current_revision=True):
    """Verify against an explicitly pinned leaf certificate; no revocation lookup."""
    if not isinstance(index, int) or index < 0:
        raise ValueError("signature index must be nonnegative")
    algorithm = c.c_int(-1)
    check_status(get_function("document_signature_verify")(int(DocumentFormat(format)), *_buffer(document), index, *_buffer(expected_certificate),
                 verification_time(at), int(bool(require_current_revision)), c.byref(algorithm)), "pdf_signature_verify")
    return SignatureAlgorithm(algorithm.value)


def pdf_certificate(pdf, *, index=0):
    return document_certificate(pdf,format=DocumentFormat.PDF,index=index)


def document_certificate(document, *, format=DocumentFormat.PDF,index=0):
    if not isinstance(index, int) or index < 0:
        raise ValueError("signature index must be nonnegative")
    return _outputs("document_signature_certificate", int(DocumentFormat(format)), *_buffer(document), index)


def verify_certificate_chain(leaf, anchor, *, intermediates=(), at=None):
    """Restricted ordered-chain validation. Unsupported constraints fail closed.

    No path discovery, network access, revocation or OCSP/CRL checking occurs.
    """
    with certificate_chain(intermediates) as chain:
        check_status(get_function("signature_certificate_verify_chain")(*_buffer(leaf), *chain,
                     *_buffer(anchor), verification_time(at)), "signature_certificate_verify_chain")


def check_certificate_crl(certificate, issuer, crl, *, at=None):
    """Check one offline direct complete CRL. Separately establish issuer trust.

    UNKNOWN never means approved; malformed or unauthentic input raises AbeError.
    An empty CRL, a stale CRL or one without nextUpdate yields UNKNOWN.
    """
    status = c.c_int(RevocationStatus.UNKNOWN)
    check_status(get_function("signature_certificate_check_crl")(*_buffer(certificate), *_buffer(issuer),
        *_buffer(crl), verification_time(at), c.byref(status)), "signature_certificate_check_crl")
    return RevocationStatus(status.value)


def verify_certificate_chain_with_crls(leaf, anchor, *, crls, intermediates=(), at=None):
    """Validate the explicit chain, then one CRL per non-anchor edge in order.

    Empty bytes represent a missing CRL. Require GOOD before approving a signer.
    """
    crls = tuple(crls)
    intermediates = tuple(intermediates)
    if len(crls) > 17 or len(intermediates) > 16:
        raise ValueError("Too many certificate/CRL entries")
    buffers = [data(crl) for crl in crls]
    pointers = (c.c_void_p * len(crls))(*(c.cast(value, c.c_void_p) for value in buffers))
    lengths = (c.c_size_t * len(crls))(*(len(crl) for crl in crls))
    status = c.c_int(RevocationStatus.UNKNOWN)
    with certificate_chain(intermediates) as chain:
        check_status(get_function("signature_certificate_verify_chain_with_crls")(*_buffer(leaf), *chain,
            *_buffer(anchor), pointers if crls else None, lengths if crls else None, len(crls),
            verification_time(at), c.byref(status)), "signature_certificate_verify_chain_with_crls")
    return RevocationStatus(status.value)


def _secret_output(name, *args):
    pointer, length = c.POINTER(c.c_ubyte)(), c.c_size_t()
    try:
        check_status(get_function(name)(*args, c.byref(pointer), c.byref(length)), name)
        return c.string_at(pointer, length.value)
    finally:
        if pointer:
            c.memset(pointer, 0, length.value)
            get_function("freeBuffer")(pointer)


def verify_ciphertext(envelope, server_public_key, algorithm, *, expected_metadata=b""):
    """Verify server's outer signature BEFORE passing returned ciphertext to ABE.

    Bind expected_metadata to the current request; application tracks replay IDs.
    This does not attest to PDF contents.
    """
    return _outputs("hybrid_cpabe_verifyBuffer_ciphertext", int(SignatureAlgorithm(algorithm)), *_buffer(server_public_key),
                    *_buffer(envelope), *_buffer(expected_metadata))


def decrypt_pdf(abe_user_key, ciphertext, expected_certificate, *, index=0, at=None, require_current_revision=True):
    return decrypt_and_verify_document(abe_user_key,ciphertext,expected_certificate,format=DocumentFormat.PDF,index=index,at=at,
                            require_current_revision=require_current_revision)


def decrypt_and_verify_document(abe_user_key,ciphertext,expected_certificate,*,format=DocumentFormat.PDF,index=0,at=None,require_current_revision=True):
    if not isinstance(index, int) or index < 0:
        raise ValueError("signature index must be nonnegative")
    return _outputs("hybrid_cpabe_decryptBuffer_and_verify_document", int(DocumentFormat(format)), *_buffer(abe_user_key), *_buffer(ciphertext),
                    *_buffer(expected_certificate), index, verification_time(at), int(bool(require_current_revision)))


def decrypt_and_verify_document_file(private_key_file,certificate_file,ciphertext_file,output_file,*,
                                     format=DocumentFormat.PDF,index=0,at=None,require_current_revision=True):
    if not isinstance(index,int) or index<0: raise ValueError("signature index must be nonnegative")
    check_status(get_function("hybrid_cpabe_decrypt_and_verify_document")(
        *(text(fspath(p)) for p in (private_key_file,certificate_file,ciphertext_file,output_file)),
        int(DocumentFormat(format)),index,verification_time(at),int(bool(require_current_revision))),
        "hybrid_cpabe_decrypt_and_verify_document")


class SignatureKey:
    """Owned native signing handle. Use a with statement or close explicitly."""
    # Public-key-only operations never require a live secret-key handle.
    verify = staticmethod(verify_signature)
    verify_document = staticmethod(verify_document)
    verify_pdf = staticmethod(verify_pdf)
    document_certificate = staticmethod(document_certificate)
    pdf_certificate = staticmethod(pdf_certificate)
    verify_csr = staticmethod(verify_csr)
    verify_certificate_chain = staticmethod(verify_certificate_chain)
    check_certificate_crl = staticmethod(check_certificate_crl)
    verify_certificate_chain_with_crls = staticmethod(verify_certificate_chain_with_crls)
    verify_ciphertext = staticmethod(verify_ciphertext)

    def __init__(self, handle, public_key, algorithm):
        self._lock = RLock()
        self._handle = handle
        self.public_key = public_key
        self.algorithm = SignatureAlgorithm(algorithm)
        self._finalizer = weakref.finalize(self, get_function("digital_signature_key_free"), handle)

    @classmethod
    def generate(cls, algorithm=SignatureAlgorithm.ML_DSA_87):
        algorithm = SignatureAlgorithm(algorithm)
        handle, public, length = c.c_void_p(), c.POINTER(c.c_ubyte)(), c.c_size_t()
        check_status(get_function("digital_signature_generate_keypair")(int(algorithm), c.byref(public),
                     c.byref(length), c.byref(handle)), "digital_signature_generate_keypair")
        try:
            return cls(handle, c.string_at(public, length.value), algorithm)
        except BaseException:
            get_function("digital_signature_key_free")(handle)
            raise
        finally:
            get_function("freeBuffer")(public)

    @classmethod
    def from_ml_dsa(cls, public_key, secret_key, parameter_set=87):
        """Raw ML-DSA keys; decode legacy setup Base64 keys before calling."""
        handle = c.c_void_p()
        check_status(get_function("digital_signature_import_ml_dsa")(int(parameter_set), *_buffer(public_key),
                     *_buffer(secret_key), c.byref(handle)), "digital_signature_import_ml_dsa")
        return cls(handle, public_key, parameter_set)

    @classmethod
    def from_encoded(cls, encoded):
        handle = c.c_void_p()
        check_status(get_function("digital_signature_import_key")(*_buffer(encoded), c.byref(handle)),
                     "digital_signature_import_key")
        try:
            algorithm = c.c_int()
            public = _outputs("digital_signature_key_public", handle, c.byref(algorithm))
            return cls(handle, public, algorithm.value)
        except BaseException:
            get_function("digital_signature_key_free")(handle)
            raise

    def export(self):
        """Export unencrypted DER PKCS#8. Protect these secret bytes."""
        with self._lock:
            self._require_open()
            pointer,length=c.POINTER(c.c_ubyte)(),c.c_size_t()
            try:
                check_status(get_function("digital_signature_export_key")(self._handle,c.byref(pointer),c.byref(length)),
                             "digital_signature_export_key")
                return c.string_at(pointer,length.value)
            finally:
                if pointer:
                    c.memset(pointer,0,length.value)
                    get_function("freeBuffer")(pointer)

    @classmethod
    def from_pkcs8(cls, encoded, *, password=b""):
        """Import DER PrivateKeyInfo/OneAsymmetricKey or PBES2 EncryptedPrivateKeyInfo."""
        handle = c.c_void_p()
        check_status(get_function("digital_signature_import_pkcs8")(*_buffer(encoded), *_buffer(password),
            c.byref(handle)), "digital_signature_import_pkcs8")
        try:
            algorithm = c.c_int()
            public = _outputs("digital_signature_key_public", handle, c.byref(algorithm))
            return cls(handle, public, algorithm.value)
        except BaseException:
            get_function("digital_signature_key_free")(handle)
            raise

    def export_pkcs8(self, *, password=None):
        """Export DER. None is plaintext; bytes (including empty) enable PBES2."""
        with self._lock:
            self._require_open()
            return _secret_output("digital_signature_export_pkcs8", self._handle,
                *_buffer(b"" if password is None else password), int(password is not None))

    def export_pkcs12(self, certificate, *, password, certificates=(), mac_iterations=600000):
        """Export RFC 9879 PBMAC1 PFX; private-key PBES2 settings are unchanged."""
        if isinstance(mac_iterations, bool) or not isinstance(mac_iterations, int) or not 1 <= mac_iterations <= 1000000:
            raise ValueError("mac_iterations must be an integer in 1..1000000")
        with self._lock:
            self._require_open()
            with certificate_chain(certificates) as chain:
                return _secret_output("digital_signature_export_pkcs12_with_mac_iterations", self._handle,
                    *_buffer(certificate), *chain, *_buffer(password), mac_iterations)

    @classmethod
    def from_pkcs12(cls, encoded, *, password):
        """Return an owned Pkcs12Identity; certificates are not implicitly trusted."""
        handle, algorithm = c.c_void_p(), c.c_int()
        leaf, chain = c.POINTER(c.c_ubyte)(), c.POINTER(c.c_ubyte)()
        leaf_len, chain_len = c.c_size_t(), c.c_size_t()
        signer = None
        try:
            check_status(get_function("digital_signature_import_pkcs12")(*_buffer(encoded), *_buffer(password),
                c.byref(handle), c.byref(leaf), c.byref(leaf_len), c.byref(chain), c.byref(chain_len)),
                "digital_signature_import_pkcs12")
            public = _outputs("digital_signature_key_public", handle, c.byref(algorithm))
            certificates = split_certificates(c.string_at(chain, chain_len.value))
            certificate = c.string_at(leaf, leaf_len.value)
            signer = cls(handle, public, algorithm.value)
            return Pkcs12Identity(signer, certificate, certificates)
        except BaseException:
            if signer is not None:
                signer.close()
            elif handle.value:
                get_function("digital_signature_key_free")(handle)
            raise
        finally:
            for pointer in (leaf, chain):
                if pointer:
                    get_function("freeBuffer")(pointer)

    def _require_open(self):
        if not self._finalizer.alive:
            raise ValueError("SignatureKey is closed")

    def sign(self, message, *, context=b""):
        with self._lock:
            self._require_open()
            return _outputs("digital_signature_sign", self._handle, *_buffer(message), *_buffer(context))

    def csr(self, subject):
        with self._lock:
            self._require_open()
            return _outputs("signature_csr_create", self._handle, text(subject))

    def issue_certificate(self, subject, *, not_before, not_after, is_ca=False,
                          subject_public_key=None, subject_algorithm=None, issuer_certificate=None):
        with self._lock:
            self._require_open()
            pk = self.public_key if subject_public_key is None else subject_public_key
            algorithm = self.algorithm if subject_algorithm is None else SignatureAlgorithm(subject_algorithm)
            return _outputs("signature_certificate_issue", self._handle, int(algorithm), *_buffer(pk), text(subject),
                            verification_time(not_before), verification_time(not_after), int(bool(is_ca)),
                            *_buffer(issuer_certificate or b""))

    def sign_pdf(self, pdf, certificate, *, chain=()):
        return self.sign_document(pdf,certificate,format=DocumentFormat.PDF,chain=chain)

    def sign_document(self, document, certificate, *, format=DocumentFormat.PDF,chain=()):
        with self._lock, certificate_chain(chain) as certs:
            self._require_open()
            return _outputs("document_signature_sign", int(DocumentFormat(format)), self._handle, *_buffer(certificate), *certs, *_buffer(document))

    def encrypt_and_sign_document(self, document, certificate, abe_public_key, policy, *, format=DocumentFormat.PDF,chain=(), scheme=Scheme.AC17, aes_key_bits=256):
        with self._lock, certificate_chain(chain) as certs:
            self._require_open()
            return _outputs("hybrid_cpabe_encryptBuffer_and_sign_document_with_params", int(DocumentFormat(format)), self._handle, *_buffer(certificate), *certs,
                            *_buffer(abe_public_key), int(Scheme(scheme)), aes_key_bits, *_buffer(document), text(policy))

    def encrypt_and_sign_file(self,public_key_file,certificate_file,document_file,policy,output_file,*,
                              format=DocumentFormat.PDF,scheme=Scheme.AC17,aes_key_bits=256):
        with self._lock:
            self._require_open()
            check_status(get_function("hybrid_cpabe_encrypt_and_sign_document_with_params")(text(fspath(public_key_file)),self._handle,
                text(fspath(certificate_file)),text(fspath(document_file)),text(policy),text(fspath(output_file)),
                int(DocumentFormat(format)),int(Scheme(scheme)),aes_key_bits),"hybrid_cpabe_encrypt_and_sign_document_with_params")

    def sign_ciphertext(self, ciphertext, *, metadata=b""):
        with self._lock:
            self._require_open()
            return _outputs("hybrid_cpabe_signBuffer_ciphertext", self._handle, *_buffer(ciphertext), *_buffer(metadata))

    def countersign_document(self, ciphertext, user_certificate, server_certificate, abe_user_key,
                           abe_public_key, policy, *, format=DocumentFormat.PDF,chain=(), scheme=Scheme.AC17, aes_key_bits=256, at=None):
        with self._lock, certificate_chain(chain) as certs:
            self._require_open()
            return _outputs("hybrid_cpabe_countersignBuffer_document_with_params", int(DocumentFormat(format)), self._handle, *_buffer(server_certificate), *certs,
                            *_buffer(abe_user_key), *_buffer(ciphertext), *_buffer(user_certificate), verification_time(at),
                            *_buffer(abe_public_key), int(Scheme(scheme)), aes_key_bits, text(policy))

    def update_detached(self, document, old_signature, old_public_key, old_algorithm, new_certificate, *, format=DocumentFormat.PDF,old_context=b""):
        with self._lock:
            self._require_open()
            return _outputs("hybrid_cpabe_updateBuffer_signature_document_from_detached", int(DocumentFormat(format)), self._handle, *_buffer(new_certificate), *_buffer(document),
                            int(SignatureAlgorithm(old_algorithm)), *_buffer(old_public_key), *_buffer(old_signature),
                            *_buffer(old_context))

    def update_legacy_ciphertext(self, ciphertext, abe_user_key, old_verification_key, new_certificate, *,format=DocumentFormat.PDF):
        with self._lock:
            self._require_open()
            return _outputs("hybrid_cpabe_updateBuffer_signature_document_from_ciphertext", int(DocumentFormat(format)), self._handle, *_buffer(new_certificate),
                            *_buffer(abe_user_key), *_buffer(old_verification_key), *_buffer(ciphertext))

    def update_legacy_file(self,certificate_file,abe_private_key_file,old_verify_key_file,ciphertext_file,output_file,*,format=DocumentFormat.PDF):
        with self._lock:
            self._require_open()
            check_status(get_function("hybrid_cpabe_update_signature_document_from_ciphertext")(self._handle,
                *(text(fspath(p)) for p in (certificate_file,abe_private_key_file,old_verify_key_file,ciphertext_file,output_file)),
                int(DocumentFormat(format))),"hybrid_cpabe_update_signature_document_from_ciphertext")

    def close(self):
        with self._lock:
            self._finalizer()

    def __enter__(self):
        with self._lock:
            self._require_open()
        return self

    def __exit__(self, *_):
        self.close()
