// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "hybrid_pq_cp_abe/pdf-signature.h"
namespace document_signatures
{
    struct Adapter
    {
        HCPABEDocumentFormat format;
        decltype(&pdf_signature_sign) sign;
        decltype(&pdf_signature_verify) verify;
        decltype(&pdf_signature_certificate) certificate;
    };
    const Adapter *find(HCPABEDocumentFormat format);
}
