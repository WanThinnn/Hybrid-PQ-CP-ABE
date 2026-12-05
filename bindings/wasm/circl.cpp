// SPDX-License-Identifier: Apache-2.0
#include "circl_ffi.h"
#include <cstdlib>
#include <cstring>
#include <emscripten.h>
#include <vector>

// Go and Emscripten have independent memories. Copy at each ABI boundary.
// v6.2 uses Module.circl; Module.tkn20 remains accepted for v6.1 consumers.
// clang-format off
EM_JS(int, circl_call, (int op, const uint8_t *a, size_t alen, const char *text, const uint8_t *b, size_t blen, CByteArray *out, CByteArray *out2), {
    const allocated = [];
    HEAPU32[out >> 2] = 0;
    HEAPU32[(out + 4) >> 2] = 0;
    if (out2)
    {
        HEAPU32[out2 >> 2] = 0;
        HEAPU32[(out2 + 4) >> 2] = 0;
    }
    let inputA;
    let result;
    try
    {
        const maxBuffer = 256 * 1024 * 1024;
        const valid = (p, n) => Number.isSafeInteger(n) && n >= 0 && n <= maxBuffer &&
            Number.isSafeInteger(p) && p >= 0 && (!n || p > 0) && p <= HEAPU8.length - n;
        if (!valid(a, alen) || !valid(b, blen)) return -1;
        if (text) {
            if (!Number.isSafeInteger(text) || text < 0 || text >= HEAPU8.length) return -1;
            let end = text;
            while (end < HEAPU8.length && end - text <= 1024 * 1024 && HEAPU8[end]) ++end;
            if (end >= HEAPU8.length || end - text > 1024 * 1024) return -1;
        }
        inputA = HEAPU8.slice(a, a + alen);
        const bridge = Module['circl'] || Module['tkn20'];
        if (typeof bridge !== 'function')
            return -1;
        result = bridge(op, inputA,
                              text ? UTF8ToString(text) : "", HEAPU8.slice(b, b + blen));
        if (!Array.isArray(result) || result.length !== (out2 ? 2 : 1) ||
            result.some(data => !(data instanceof Uint8Array) || data.length > maxBuffer))
            return -1;
        const outputs = [ out, out2 ];
        for (let i = 0; i < result.length; ++i)
        {
            const data = result[i];
            const ptr = _malloc(data.length || 1);
            if (!ptr)
                throw new Error('CIRCL allocation failed');
            allocated.push(ptr);
            HEAPU8.set(data, ptr);
            HEAPU32[outputs[i] >> 2] = ptr;
            HEAPU32[(outputs[i] + 4) >> 2] = data.length;
        }
        return 0;
    }
    catch (error)
    {
        for (const ptr of allocated)
            _free(ptr);
        HEAPU32[out >> 2] = 0;
        HEAPU32[(out + 4) >> 2] = 0;
        if (out2)
        {
            HEAPU32[out2 >> 2] = 0;
            HEAPU32[(out2 + 4) >> 2] = 0;
        }
        return -1;
    }
    finally
    {
        if (op === 4 || op === 5 || op === 7)
            if (inputA) inputA.fill(0);
        if (op === 7 && Array.isArray(result))
            for (const bytes of result) if (bytes instanceof Uint8Array) bytes.fill(0);
    }
});
// clang-format on

extern "C"
{
    int CIRCL_MLDSA_Key(int parameter, const uint8_t *encoded, size_t length,
                        uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len)
    {
        const char *text = parameter == 44 ? "44" : parameter == 65 ? "65"
                                                : parameter == 87   ? "87"
                                                                    : nullptr;
        if (!text || !encoded || !pk || !sk || length > 4896)
            return -1;
        CByteArray a{}, b{};
        int status = circl_call(7, encoded, length, text, nullptr, 0, &a, &b);
        if (status == 0 && a.len == pk_len && b.len == sk_len)
        {
            std::memcpy(pk, a.data, pk_len);
            std::memcpy(sk, b.data, sk_len);
        }
        else
            status = -1;
        if (b.data)
        {
            volatile uint8_t *p = b.data;
            for (size_t i = 0; i < b.len; ++i)
                p[i] = 0;
        }
        free(a.data);
        free(b.data);
        return status;
    }
    int CIRCL_Ed448_PublicKey(const uint8_t *seed, uint8_t *pk)
    {
        if (!seed || !pk)
            return -1;
        CByteArray out{};
        int status = circl_call(4, seed, 57, nullptr, nullptr, 0, &out, nullptr);
        if (status == 0 && out.len == 57)
            std::memcpy(pk, out.data, 57);
        else
            status = -1;
        free(out.data);
        return status;
    }

    int CIRCL_Ed448_Sign(const uint8_t *seed, const uint8_t *message, size_t length, uint8_t *signature)
    {
        if (!seed || !signature || length > 1024 || (!message && length))
            return -1;
        CByteArray out{};
        int status = circl_call(5, seed, 57, nullptr, message, length, &out, nullptr);
        if (status == 0 && out.len == 114)
            std::memcpy(signature, out.data, 114);
        else
            status = -1;
        free(out.data);
        return status;
    }

    int CIRCL_Ed448_Verify(const uint8_t *pk, const uint8_t *message, size_t length, const uint8_t *signature)
    {
        if (!pk || !signature || length > 1024 || (!message && length))
            return -1;
        std::vector<uint8_t> encoded(signature, signature + 114);
        if (length)
            encoded.insert(encoded.end(), message, message + length);
        CByteArray out{};
        int status = circl_call(6, pk, 57, nullptr, encoded.data(), encoded.size(), &out, nullptr);
        if (status != 0 || out.len != 1 || out.data[0] != 1)
            status = -1;
        free(out.data);
        return status;
    }

    void TKN20_FreeByteArray(CByteArray a) { free(a.data); }
    int TKN20_Setup(CByteArray *pk, CByteArray *msk)
    {
        return circl_call(0, nullptr, 0, nullptr, nullptr, 0, pk, msk);
    }
    int TKN20_KeyGen(uint8_t *msk, size_t n, char *attrs, CByteArray *out)
    {
        return circl_call(1, msk, n, attrs, nullptr, 0, out, nullptr);
    }
    int TKN20_Encrypt(uint8_t *pk, size_t n, char *policy, uint8_t *msg, size_t m, CByteArray *out)
    {
        return circl_call(2, pk, n, policy, msg, m, out, nullptr);
    }
    int TKN20_Decrypt(uint8_t *sk, size_t n, uint8_t *ct, size_t m, CByteArray *out)
    {
        return circl_call(3, sk, n, nullptr, ct, m, out, nullptr);
    }
}
