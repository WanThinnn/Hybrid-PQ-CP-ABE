# SPDX-License-Identifier: Apache-2.0
"""Native C ABI loader for the Hybrid-PQ-CP-ABE library."""
import ctypes
from ctypes import POINTER, c_char_p, c_ubyte, c_size_t
import os
import platform
from pathlib import Path

_PACKAGE_DIR = Path(__file__).resolve().parents[1]
_SYSTEM = platform.system()
_LIBRARY_NAMES = {
    "Windows": "libhybrid-pq-cp-abe.dll",
    "Linux": "libhybrid-pq-cp-abe.so",
    "Darwin": "libhybrid-pq-cp-abe.dylib",
}
if _SYSTEM not in _LIBRARY_NAMES:
    raise OSError(f"Unsupported operating system: {_SYSTEM}")

_lib_name = _LIBRARY_NAMES[_SYSTEM]
_candidates = [_PACKAGE_DIR / "_libs" / _lib_name]
if os.environ.get("HCPABE_NATIVE_LIBRARY"):
    # Explicit development override: never silently fall back to another binary.
    _override = Path(os.environ["HCPABE_NATIVE_LIBRARY"]).expanduser().resolve()
    if not _override.is_file():
        raise OSError(f"HCPABE_NATIVE_LIBRARY does not exist: {_override}")
    _candidates = [_override]

# Keep source-tree development working until platform wheels are produced.
_repo_root = _PACKAGE_DIR.parents[2]
if not os.environ.get("HCPABE_NATIVE_LIBRARY") and (_repo_root / "Makefile").is_file() and (_repo_root / "bindings" / "python").is_dir():
    _candidates.append(_repo_root / "lib" / _lib_name)

_lib_path = next((path for path in _candidates if path.is_file()), None)
if _lib_path is None:
    raise OSError(
        f"Native library {_lib_name!r} not found. Checked: "
        + ", ".join(str(path) for path in _candidates)
        + ". Build the native library locally or install a wheel containing the binaries."
    )

# Retain the handles for the process lifetime so dependent DLLs stay discoverable.
_dll_directories = []
if _SYSTEM == "Windows":
    _circl_path = _lib_path.parent / "libcircl_ffi.dll"
    if not _circl_path.is_file():
        raise OSError(
            "Missing Windows CIRCL runtime. Ship libcircl_ffi.dll beside "
            "libhybrid-pq-cp-abe.dll."
        )
    if hasattr(os, "add_dll_directory"):
        _dll_directories.append(os.add_dll_directory(str(_lib_path.parent)))
    # Keep the explicitly loaded runtime handle alive for the process lifetime.
    _circl_handles = [ctypes.WinDLL(str(_circl_path))]

abe_lib = ctypes.CDLL(str(_lib_path))

# Setup function prototypes
abe_lib.setup.argtypes = [c_char_p]
abe_lib.setup.restype = ctypes.c_int

abe_lib.generateSecretKey.argtypes = [c_char_p, c_char_p, c_char_p]
abe_lib.generateSecretKey.restype = ctypes.c_int

abe_lib.hybrid_cpabe_encrypt.argtypes = [c_char_p, c_char_p, c_char_p, c_char_p]
abe_lib.hybrid_cpabe_encrypt.restype = ctypes.c_int

abe_lib.hybrid_cpabe_decrypt.argtypes = [c_char_p, c_char_p, c_char_p]
abe_lib.hybrid_cpabe_decrypt.restype = ctypes.c_int

abe_lib.getVersion.argtypes = []
abe_lib.getVersion.restype = c_char_p

abe_lib.getErrorMessage.argtypes = [ctypes.c_int]
abe_lib.getErrorMessage.restype = c_char_p

# Ctypes types for buffers
c_ubyte_p = POINTER(c_ubyte)

abe_lib.hybrid_cpabe_encryptBuffer.argtypes = [
    c_ubyte_p, c_size_t, # publicKey, pkLen
    c_ubyte_p, c_size_t, # plaintext, ptLen
    c_char_p,            # policy
    POINTER(c_ubyte_p), POINTER(c_size_t) # ciphertext, ctLen
]
abe_lib.hybrid_cpabe_encryptBuffer.restype = ctypes.c_int

abe_lib.hybrid_cpabe_decryptBuffer.argtypes = [
    c_ubyte_p, c_size_t, # privateKey, skLen
    c_ubyte_p, c_size_t, # ciphertext, ctLen
    POINTER(c_ubyte_p), POINTER(c_size_t) # plaintext, ptLen
]
abe_lib.hybrid_cpabe_decryptBuffer.restype = ctypes.c_int

# PQC hybrid functions
abe_lib.hybrid_cpabe_setup_with_pqc.argtypes = [c_char_p]
abe_lib.hybrid_cpabe_setup_with_pqc.restype = ctypes.c_int

abe_lib.hybrid_cpabe_encrypt_and_sign.argtypes = [c_char_p, c_char_p, c_char_p, c_char_p, c_char_p]
abe_lib.hybrid_cpabe_encrypt_and_sign.restype = ctypes.c_int

abe_lib.hybrid_cpabe_decrypt_and_verify.argtypes = [c_char_p, c_char_p, c_char_p, c_char_p]
abe_lib.hybrid_cpabe_decrypt_and_verify.restype = ctypes.c_int

abe_lib.hybrid_cpabe_encryptBuffer_and_sign.argtypes = [
    c_ubyte_p, c_size_t, # publicKey, pkLen
    c_ubyte_p, c_size_t, # pqcPrivKey, pqcPrivLen
    c_ubyte_p, c_size_t, # plaintext, ptLen
    c_char_p,            # policy
    POINTER(c_ubyte_p), POINTER(c_size_t) # ciphertext, ctLen
]
abe_lib.hybrid_cpabe_encryptBuffer_and_sign.restype = ctypes.c_int

abe_lib.hybrid_cpabe_decryptBuffer_and_verify.argtypes = [
    c_ubyte_p, c_size_t, # privateKey, skLen
    c_ubyte_p, c_size_t, # pqcPubKey, pqcPubLen
    c_ubyte_p, c_size_t, # ciphertext, ctLen
    POINTER(c_ubyte_p), POINTER(c_size_t) # plaintext, ptLen
]
abe_lib.hybrid_cpabe_decryptBuffer_and_verify.restype = ctypes.c_int

abe_lib.freeBuffer.argtypes = [c_ubyte_p]
abe_lib.freeBuffer.restype = None

# Scheme enum
CPABE_SCHEME_AC17 = 0
CPABE_SCHEME_TKN20 = 1
CPABE_SCHEME_COVERCRYPT = 2

# --- WITH SCHEME BINDINGS ---
abe_lib.setup_with_scheme.argtypes = [c_char_p, ctypes.c_int]
abe_lib.setup_with_scheme.restype = ctypes.c_int

abe_lib.hybrid_cpabe_setup_with_pqc_scheme.argtypes = [c_char_p, ctypes.c_int]
abe_lib.hybrid_cpabe_setup_with_pqc_scheme.restype = ctypes.c_int

abe_lib.generateSecretKey_with_scheme.argtypes = [c_char_p, c_char_p, c_char_p, ctypes.c_int]
abe_lib.generateSecretKey_with_scheme.restype = ctypes.c_int

abe_lib.hybrid_cpabe_encrypt_with_scheme.argtypes = [c_char_p, c_char_p, c_char_p, c_char_p, ctypes.c_int]
abe_lib.hybrid_cpabe_encrypt_with_scheme.restype = ctypes.c_int

abe_lib.hybrid_cpabe_encryptBuffer_with_scheme.argtypes = [
    c_ubyte_p, c_size_t, # publicKey, pkLen
    c_ubyte_p, c_size_t, # plaintext, ptLen
    c_char_p,            # policy
    POINTER(c_ubyte_p), POINTER(c_size_t), # ciphertext, ctLen
    ctypes.c_int         # scheme
]
abe_lib.hybrid_cpabe_encryptBuffer_with_scheme.restype = ctypes.c_int

abe_lib.hybrid_cpabe_encrypt_and_sign_with_scheme.argtypes = [c_char_p, c_char_p, c_char_p, c_char_p, c_char_p, ctypes.c_int]
abe_lib.hybrid_cpabe_encrypt_and_sign_with_scheme.restype = ctypes.c_int

abe_lib.hybrid_cpabe_encryptBuffer_and_sign_with_scheme.argtypes = [
    c_ubyte_p, c_size_t, # publicKey, pkLen
    c_ubyte_p, c_size_t, # pqcPrivKey, pqcPrivLen
    c_ubyte_p, c_size_t, # plaintext, ptLen
    c_char_p,            # policy
    POINTER(c_ubyte_p), POINTER(c_size_t), # ciphertext, ctLen
    ctypes.c_int         # scheme
]
abe_lib.hybrid_cpabe_encryptBuffer_and_sign_with_scheme.restype = ctypes.c_int

# Remaining public C API functions from hybrid-pq-cp-abe.h.
# Returned native buffers must be released with freeBuffer, never libc.free().
_out_buf = POINTER(c_ubyte_p)
_out_len = POINTER(c_size_t)

def _declare(name, argtypes):
    func = getattr(abe_lib, name)
    func.argtypes = argtypes
    func.restype = ctypes.c_int

_declare("hybrid_cpabe_setupBuffer_with_scheme",
         [_out_buf, _out_len, _out_buf, _out_len, ctypes.c_int])
_declare("hybrid_cpabe_setupBuffer_with_pqc_scheme",
         [_out_buf, _out_len, _out_buf, _out_len,
          _out_buf, _out_len, _out_buf, _out_len, ctypes.c_int])
_declare("hybrid_cpabe_genkeyBuffer_with_scheme",
         [c_ubyte_p, c_size_t, c_char_p, _out_buf, _out_len, ctypes.c_int])

_declare("hybrid_cpabe_covercrypt_add_attribute",
         [c_char_p, c_char_p, c_char_p, c_char_p, c_char_p])
_declare("hybrid_cpabe_covercrypt_add_dimension", [c_char_p, c_char_p, c_char_p])
_declare("hybrid_cpabe_covercrypt_add_attributeBuffer",
         [c_ubyte_p, c_size_t, c_char_p, c_char_p, c_char_p,
          _out_buf, _out_len, _out_buf, _out_len])
_declare("hybrid_cpabe_covercrypt_add_dimensionBuffer",
         [c_ubyte_p, c_size_t, c_char_p, _out_buf, _out_len, _out_buf, _out_len])

_declare("ml_dsa_87_generate_keypair", [_out_buf, _out_len, _out_buf, _out_len])
_declare("ml_dsa_87_sign", [c_ubyte_p, c_size_t, c_ubyte_p, _out_buf, _out_len])
_declare("ml_dsa_87_verify", [c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, c_ubyte_p])

_declare("aes_gcm_encrypt",
         [c_ubyte_p, c_size_t, c_ubyte_p, c_size_t,
          c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, _out_buf, _out_len])
_declare("aes_gcm_decrypt",
         [c_ubyte_p, c_size_t, c_ubyte_p, c_size_t,
          c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, _out_buf, _out_len])

# Additive primitives are optional so legacy releases can still be imported.
# Calling an unavailable modern operation gives a clear capability error.
def get_function(name):
    function = getattr(abe_lib, name, None)
    if function is None:
        raise NotImplementedError(f"Native library does not support {name}; rebuild or install a matching release")
    return function

_workflow_shapes = {
    "profile_encrypt": [ctypes.c_void_p, c_ubyte_p, c_size_t, ctypes.c_void_p, ctypes.c_void_p, c_size_t,
        c_ubyte_p, c_size_t, ctypes.c_int, ctypes.c_int, c_ubyte_p, c_size_t, c_char_p, _out_buf, _out_len],
    "profile_decrypt": [ctypes.c_void_p, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t,
        c_size_t, ctypes.c_uint64, ctypes.c_int, _out_buf, _out_len],
    "encrypt": [ctypes.c_void_p, c_ubyte_p, c_size_t, ctypes.c_void_p, ctypes.c_void_p, c_size_t,
        c_ubyte_p, c_size_t, ctypes.c_int, ctypes.c_int, c_ubyte_p, c_size_t, c_char_p, _out_buf, _out_len],
    "decrypt": [c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t,
        c_size_t, ctypes.c_uint64, ctypes.c_int, _out_buf, _out_len],
    "countersign": [ctypes.c_void_p, c_ubyte_p, c_size_t, ctypes.c_void_p, ctypes.c_void_p, c_size_t,
        c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, ctypes.c_uint64,
        c_ubyte_p, c_size_t, ctypes.c_int, ctypes.c_int, c_char_p, _out_buf, _out_len],
    "detached": [ctypes.c_void_p, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, ctypes.c_int,
        c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, _out_buf, _out_len],
    "legacy": [ctypes.c_void_p, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t,
        c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, _out_buf, _out_len],
}

_parameterized_exports = {
    "digital_signature_export_pkcs8": [ctypes.c_void_p, c_ubyte_p, c_size_t, ctypes.c_int, _out_buf, _out_len],
    "digital_signature_import_pkcs8": [c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, POINTER(ctypes.c_void_p)],
    "digital_signature_export_pkcs12": [ctypes.c_void_p, c_ubyte_p, c_size_t, ctypes.c_void_p, ctypes.c_void_p,
        c_size_t, c_ubyte_p, c_size_t, _out_buf, _out_len],
    "digital_signature_export_pkcs12_with_mac_iterations": [ctypes.c_void_p, c_ubyte_p, c_size_t, ctypes.c_void_p,
        ctypes.c_void_p, c_size_t, c_ubyte_p, c_size_t, ctypes.c_uint32, _out_buf, _out_len],
    "digital_signature_import_pkcs12": [c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, POINTER(ctypes.c_void_p),
        _out_buf, _out_len, _out_buf, _out_len],
    "signature_certificate_check_crl": [c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t,
        ctypes.c_uint64, POINTER(ctypes.c_int)],
    "signature_certificate_verify_chain_with_crls": [c_ubyte_p, c_size_t, ctypes.c_void_p, ctypes.c_void_p,
        c_size_t, c_ubyte_p, c_size_t, ctypes.c_void_p, ctypes.c_void_p, c_size_t, ctypes.c_uint64, POINTER(ctypes.c_int)],
    "hybrid_cpabe_covercrypt_add_attributeBuffer_with_mode": [c_ubyte_p, c_size_t,
        c_char_p, c_char_p, c_char_p, ctypes.c_int, _out_buf, _out_len, _out_buf, _out_len],
    "hybrid_cpabe_genkeyBuffer_with_signing": [c_ubyte_p, c_size_t, c_char_p,
        _out_buf, _out_len, _out_buf, _out_len, POINTER(ctypes.c_void_p), ctypes.c_int, ctypes.c_int],
    "hybrid_cpabe_createUserKeysBuffer_with_signing": [c_ubyte_p, c_size_t,
        _out_buf, _out_len, _out_buf, _out_len, POINTER(ctypes.c_void_p), ctypes.c_int],
    "digital_signature_export_key": [ctypes.c_void_p, _out_buf, _out_len],
    "digital_signature_import_key": [c_ubyte_p, c_size_t, POINTER(ctypes.c_void_p)],
    "digital_signature_key_public": [ctypes.c_void_p, POINTER(ctypes.c_int), _out_buf, _out_len],
    "digital_signature_generate_keypair": [ctypes.c_int, _out_buf, _out_len, POINTER(ctypes.c_void_p)],
    "digital_signature_sign": [ctypes.c_void_p, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, _out_buf, _out_len],
    "digital_signature_verify": [ctypes.c_int, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t],
    "digital_signature_import_ml_dsa": [ctypes.c_int, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, POINTER(ctypes.c_void_p)],
    "signature_csr_create": [ctypes.c_void_p, c_char_p, _out_buf, _out_len],
    "signature_csr_verify": [c_ubyte_p,c_size_t,ctypes.c_int,c_ubyte_p,c_size_t],
    "user_profile_csr": [ctypes.c_void_p, c_char_p, _out_buf, _out_len],
    "user_profile_certificate": [ctypes.c_void_p, c_char_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_int, _out_buf, _out_len],
    "signature_certificate_issue": [ctypes.c_void_p, ctypes.c_int, c_ubyte_p, c_size_t, c_char_p,
        ctypes.c_uint64, ctypes.c_uint64, ctypes.c_int, c_ubyte_p, c_size_t, _out_buf, _out_len],
    "signature_certificate_verify_chain": [c_ubyte_p, c_size_t, ctypes.c_void_p, ctypes.c_void_p, c_size_t,
        c_ubyte_p, c_size_t, ctypes.c_uint64],
    "pdf_signature_sign": [ctypes.c_void_p, c_ubyte_p, c_size_t, ctypes.c_void_p, ctypes.c_void_p, c_size_t,
        c_ubyte_p, c_size_t, _out_buf, _out_len],
    "user_profile_sign_pdf": [ctypes.c_void_p, c_ubyte_p, c_size_t, ctypes.c_void_p, ctypes.c_void_p, c_size_t,
        c_ubyte_p, c_size_t, _out_buf, _out_len],
    "pdf_signature_verify": [c_ubyte_p, c_size_t, c_size_t, c_ubyte_p, c_size_t, ctypes.c_uint64,
        ctypes.c_int, POINTER(ctypes.c_int)],
    "pdf_signature_certificate": [c_ubyte_p, c_size_t, c_size_t, _out_buf, _out_len],
    "hybrid_cpabe_signBuffer_ciphertext": [ctypes.c_void_p, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, _out_buf, _out_len],
    "hybrid_cpabe_verifyBuffer_ciphertext": [ctypes.c_int, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, _out_buf, _out_len],
    "user_profile_create": [c_char_p, c_ubyte_p, c_size_t, ctypes.c_int],
    "user_profile_load": [c_char_p, POINTER(ctypes.c_void_p)],
    "user_profile_public_key": [ctypes.c_void_p, POINTER(ctypes.c_int), _out_buf, _out_len],
    "user_profile_sign": [ctypes.c_void_p, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, _out_buf, _out_len],
    "user_profile_decrypt": [ctypes.c_void_p, c_ubyte_p, c_size_t, _out_buf, _out_len],
    "user_profile_decrypt_and_verify": [ctypes.c_void_p, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, _out_buf, _out_len],
    "hybrid_cpabe_setup_with_ml_dsa": [c_char_p, ctypes.c_int, ctypes.c_int],
    "hybrid_cpabe_setup_with_signing_keys": [c_char_p, ctypes.c_int, ctypes.c_int],
    "hybrid_cpabe_setupBuffer_with_ml_dsa": [_out_buf, _out_len] * 4 + [ctypes.c_int, ctypes.c_int],
    "hybrid_cpabe_encryptBuffer_with_params": [c_ubyte_p, c_size_t, c_ubyte_p, c_size_t,
                                                c_char_p, _out_buf, _out_len, ctypes.c_int, ctypes.c_int],
    "hybrid_cpabe_encryptBuffer_and_sign_with_params": [
        c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t,
        c_char_p, _out_buf, _out_len, ctypes.c_int, ctypes.c_int, ctypes.c_int],
    "hybrid_cpabe_encrypt_with_params": [c_char_p] * 4 + [ctypes.c_int] * 2,
    "hybrid_cpabe_encrypt_and_sign_with_params": [c_char_p] * 5 + [ctypes.c_int] * 3,
    "hybrid_cpabe_covercrypt_ml_kem_parameter_set": [],
    "hybrid_cpabe_covercrypt_setupBuffer_from_json": [c_char_p, ctypes.c_int, _out_buf, _out_len, _out_buf, _out_len],
    "hybrid_cpabe_covercrypt_add_dimensionBuffer_with_mode": [
        c_ubyte_p, c_size_t, c_char_p, ctypes.c_int, _out_buf, _out_len, _out_buf, _out_len],
    "aes_gcm_generate_key": [ctypes.c_int, _out_buf, _out_len],
    "ml_dsa_get_sizes": [ctypes.c_int, _out_len, _out_len, _out_len],
    "ml_dsa_generate_keypair": [ctypes.c_int, _out_buf, _out_len, _out_buf, _out_len],
    "ml_dsa_sign": [ctypes.c_int, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, _out_buf, _out_len],
    "ml_dsa_verify": [ctypes.c_int, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t],
    "ml_kem_get_sizes": [ctypes.c_int, _out_len, _out_len, _out_len, _out_len],
    "ml_kem_generate_keypair": [ctypes.c_int, _out_buf, _out_len, _out_buf, _out_len],
    "ml_kem_encapsulate": [ctypes.c_int, c_ubyte_p, c_size_t, _out_buf, _out_len, _out_buf, _out_len],
    "ml_kem_decapsulate": [ctypes.c_int, c_ubyte_p, c_size_t, c_ubyte_p, c_size_t, _out_buf, _out_len],
}
for _document_name, _pdf_name in {
    "document_signature_sign": "pdf_signature_sign", "user_profile_sign_document": "user_profile_sign_pdf",
    "document_signature_verify": "pdf_signature_verify", "document_signature_certificate": "pdf_signature_certificate",
    "hybrid_cpabe_encryptBuffer_and_sign_document_with_params": "encrypt", "hybrid_cpabe_decryptBuffer_and_verify_document": "decrypt",
    "user_profile_encryptBuffer_and_sign_document_with_params": "profile_encrypt", "user_profile_decryptBuffer_and_verify_document": "profile_decrypt",
    "hybrid_cpabe_countersignBuffer_document_with_params": "countersign", "hybrid_cpabe_updateBuffer_signature_document_from_detached": "detached",
    "hybrid_cpabe_updateBuffer_signature_document_from_ciphertext": "legacy",
}.items():
    _shape = _workflow_shapes[_pdf_name] if _pdf_name in _workflow_shapes else _parameterized_exports[_pdf_name]
    _parameterized_exports[_document_name] = [ctypes.c_int, *_shape]
_parameterized_exports.update({
    "hybrid_cpabe_encrypt_and_sign_document_with_params": [c_char_p,ctypes.c_void_p,c_char_p,c_char_p,c_char_p,c_char_p,ctypes.c_int,ctypes.c_int,ctypes.c_int],
    "hybrid_cpabe_decrypt_and_verify_document": [c_char_p,c_char_p,c_char_p,c_char_p,ctypes.c_int,c_size_t,ctypes.c_uint64,ctypes.c_int],
    "hybrid_cpabe_update_signature_document_from_ciphertext": [ctypes.c_void_p,c_char_p,c_char_p,c_char_p,c_char_p,c_char_p,ctypes.c_int],
})
for _name, _arguments in _parameterized_exports.items():
    if hasattr(abe_lib, _name):
        _declare(_name, _arguments)

if hasattr(abe_lib, "user_profile_free"):
    abe_lib.user_profile_free.argtypes = [ctypes.c_void_p]
    abe_lib.user_profile_free.restype = None
if hasattr(abe_lib, "digital_signature_key_free"):
    abe_lib.digital_signature_key_free.argtypes = [ctypes.c_void_p]
    abe_lib.digital_signature_key_free.restype = None
