#pragma once
#include <cstddef>
#include <cstdint>

// Internal, fixed-size ABI using the existing CIRCL Go runtime. Pure Ed448,
// empty context, bounded Composite representatives. Caller owns all buffers.
extern "C"
{
    int CIRCL_Ed448_PublicKey(const uint8_t *seed57, uint8_t *public57);
    int CIRCL_Ed448_Sign(const uint8_t *seed57, const uint8_t *message, size_t length, uint8_t *signature114);
    int CIRCL_Ed448_Verify(const uint8_t *public57, const uint8_t *message, size_t length, const uint8_t *signature114);
}
