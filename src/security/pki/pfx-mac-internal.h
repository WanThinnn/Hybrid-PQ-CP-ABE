// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "der-internal.h"
#include <cstdint>

namespace pfx_mac {
key_der::Bytes create(key_der::View authenticated_safe, key_der::View password, uint32_t iterations);
void verify(key_der::View authenticated_safe, key_der::View password, key_der::View mac_data);
}
