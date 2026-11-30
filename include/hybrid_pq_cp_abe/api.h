// SPDX-License-Identifier: Apache-2.0
#ifndef HCPABE_API_H
#define HCPABE_API_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#ifdef BUILD_DLL
// When building (exporting) the DLL library
#define LIB_API __declspec(dllexport)
#elif defined(USE_DLL)
// When using (importing) the DLL library
#define LIB_API __declspec(dllimport)
#else
// When using the static library
#define LIB_API
#endif
#else
// Export public functions for other OS (Linux/macOS)
#define LIB_API __attribute__((visibility("default")))
#endif

typedef enum
{
    HCPABE_SUCCESS = 0,
    HCPABE_ERR_FILE_NOT_FOUND = -1,
    HCPABE_ERR_INVALID_KEY = -2,
    HCPABE_ERR_POLICY_MISMATCH = -3,
    HCPABE_ERR_CRYPTO_FAILED = -4,
    HCPABE_ERR_INVALID_PARAM = -5,
    HCPABE_ERR_MEMORY = -6,
    HCPABE_ERR_UNSUPPORTED_FORMAT = -7,
    HCPABE_ERR_VERSION_MISMATCH = -8,
    HCPABE_ERR_SIGNATURE_INVALID = -9
} HCPABEError;

#ifdef __cplusplus
extern "C"
{
#endif

    LIB_API const char *getVersion(void);
    LIB_API const char *getErrorMessage(int errorCode);
    LIB_API void freeBuffer(unsigned char *buffer);

#ifdef __cplusplus
}
#endif

#endif
