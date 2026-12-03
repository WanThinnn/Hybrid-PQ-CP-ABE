// SPDX-License-Identifier: Apache-2.0
#ifndef HCPABE_CRYPTO_PARAMS_H
#define HCPABE_CRYPTO_PARAMS_H

#include <stddef.h>

#ifdef __cplusplus
namespace HybridCPABE
{
    constexpr size_t GCM_IV_SIZE = 12;
    constexpr size_t AES_KEY_SIZE = 32;
}
#endif

/* Parameter enums and constants only. Functions live in dedicated API headers
 * included by hybrid-pq-cp-abe.h. ML-DSA/ML-KEM suffixes
 * name parameter sets, not bit counts. No dependency on the API header.
 */

typedef enum
{
    HCPABE_AES_128 = 128,
    HCPABE_AES_192 = 192,
    HCPABE_AES_256 = 256
} HCPABEAesKeyBits;

typedef enum
{
    HCPABE_ML_DSA_44 = 44,
    HCPABE_ML_DSA_65 = 65,
    HCPABE_ML_DSA_87 = 87
} HCPABEMlDsaParameterSet;

typedef enum
{
    HCPABE_ML_KEM_512 = 512,
    HCPABE_ML_KEM_768 = 768,
    HCPABE_ML_KEM_1024 = 1024
} HCPABEMlKemParameterSet;

enum
{
    HCPABE_DEFAULT_AES_BITS = HCPABE_AES_256,
    HCPABE_DEFAULT_ML_DSA = HCPABE_ML_DSA_87,
    HCPABE_COVERCRYPT_ML_KEM = HCPABE_ML_KEM_768
};

enum
{
    HCPABE_COMPOSITE_MLDSA44_ED25519 = 0,
    HCPABE_COMPOSITE_MLDSA65_ED25519 = 1,
    HCPABE_COMPOSITE_MLDSA87_ED448 = 2,
    HCPABE_COMPOSITE_MLDSA87_ECDSA_P384 = 3
};

typedef enum
{
    HCPABE_SIGNATURE_MLDSA44_ED25519 = HCPABE_COMPOSITE_MLDSA44_ED25519,
    HCPABE_SIGNATURE_MLDSA65_ED25519 = HCPABE_COMPOSITE_MLDSA65_ED25519,
    HCPABE_SIGNATURE_MLDSA87_ED448 = HCPABE_COMPOSITE_MLDSA87_ED448,
    HCPABE_SIGNATURE_MLDSA87_ECDSA_P384 = HCPABE_COMPOSITE_MLDSA87_ECDSA_P384,
    HCPABE_SIGNATURE_MLDSA44 = 44,
    HCPABE_SIGNATURE_MLDSA65 = 65,
    HCPABE_SIGNATURE_MLDSA87 = 87
} HCPABESignatureAlgorithm;

/* Embedded-signature adapters. Only PDF is implemented in this version.
 * Future formats (e.g. DOCX/OOXML) get independent adapters and wire IDs. */
typedef enum
{
    HCPABE_DOCUMENT_PDF = 1
} HCPABEDocumentFormat;

#endif
