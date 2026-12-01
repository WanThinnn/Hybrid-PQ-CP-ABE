// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "hybrid_pq_cp_abe/composite-signature.h"
#include "hybrid_pq_cp_abe/user-profile.h"
#include <cryptopp/secblock.h>
#include <memory>
#include <vector>

namespace signature_keys
{
    using Key = std::unique_ptr<HCPABESignatureKey, decltype(&digital_signature_key_free)>;
    // Default DER PKCS#8; legacy seedless composite profiles retain their old
    // representation internally. decode accepts both legacy SDK and DER formats.
    CryptoPP::SecByteBlock encode(const HCPABESignatureKey &key);
    Key decode(const unsigned char *data, size_t size);
    CryptoPP::SecByteBlock pkcs8_encode(const HCPABESignatureKey &key);
    Key pkcs8_decode(const unsigned char *data, size_t size);
    const std::vector<unsigned char> &public_key(const HCPABESignatureKey &key);
    int algorithm(const HCPABESignatureKey &key);
    const HCPABESignatureKey *profile_key(const HCPABEUserProfile *profile);
    const CryptoPP::SecByteBlock &profile_abe(const HCPABEUserProfile *profile);
}
