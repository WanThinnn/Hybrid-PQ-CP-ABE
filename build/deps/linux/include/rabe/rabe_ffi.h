// SPDX-License-Identifier: Apache-2.0
#ifndef HCPABE_RABE_FFI_H
#define HCPABE_RABE_FFI_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C"
{
#endif

    typedef struct
    {
        uint8_t *data;
        size_t len;
    } hcpabe_rabe_buffer;
    enum
    {
        HCPABE_RABE_OK = 0,
        HCPABE_RABE_INVALID_INPUT = -1,
        HCPABE_RABE_INVALID_KEY = -2,
        HCPABE_RABE_CRYPTO_ERROR = -3,
        HCPABE_RABE_PANIC = -4,
        HCPABE_RABE_LIMIT = -5
    };
    /* Per-operation budgets (bytes unless stated otherwise). Oversize inputs
     * return HCPABE_RABE_LIMIT before cryptographic operations. */
    enum {
        HCPABE_RABE_MAX_PUBLIC_JSON = 65536,
        HCPABE_RABE_MAX_KEY_JSON = 1048576,
        HCPABE_RABE_MAX_CIPHERTEXT_JSON = 8388608,
        HCPABE_RABE_MAX_MESSAGE = 1048576,
        HCPABE_RABE_MAX_POLICY = 16384,
        HCPABE_RABE_MAX_ATTRIBUTES = 128,
        HCPABE_RABE_MAX_ATTRIBUTE_BYTES = 256,
        HCPABE_RABE_MAX_POLICY_DEPTH = 32
    };

    /* SDK-owned AC17 CP-ABE bridge. Inputs are borrowed pointer/length pairs.
     * Keys/ciphertexts are UTF-8 JSON using rabe's serde representation; messages
     * are arbitrary bytes. Attributes are whitespace-separated UTF-8 strings;
     * policy syntax is rabe HumanPolicy (quoted leaves).
     * Inputs must be valid and outputs distinct, aligned, initially {NULL,0},
     * and not alias input memory. No Rust object pointer crosses this ABI.
     * Release each returned buffer using hcpabe_rabe_buffer_free, NOT free/delete.
     * Free resets the buffer and clears its bytes. All lengths use size_t.
     * Catchable Rust panics return HCPABE_RABE_PANIC; panic=abort builds cannot
     * recover from a backend panic. No guarantee is made about wiping rabe's
     * internal key objects; only bridge-owned output buffers are cleared.
     */
    int32_t hcpabe_rabe_ac17_setup(hcpabe_rabe_buffer *pk, hcpabe_rabe_buffer *msk);
    int32_t hcpabe_rabe_ac17_keygen(const uint8_t *msk, size_t msk_len,
                                    const uint8_t *attributes, size_t attributes_len, hcpabe_rabe_buffer *sk);
    int32_t hcpabe_rabe_ac17_encrypt(const uint8_t *pk, size_t pk_len,
                                     const uint8_t *policy, size_t policy_len, const uint8_t *message, size_t message_len,
                                     hcpabe_rabe_buffer *ciphertext);
    int32_t hcpabe_rabe_ac17_decrypt(const uint8_t *sk, size_t sk_len,
                                     const uint8_t *ciphertext, size_t ciphertext_len, hcpabe_rabe_buffer *message);
    void hcpabe_rabe_buffer_free(hcpabe_rabe_buffer *buffer);
    /* Thread-local diagnostic, valid until the next operation on the same thread. */
    const char *hcpabe_rabe_last_error(void);
#ifdef __cplusplus
}
#endif
#endif
