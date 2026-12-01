// SPDX-License-Identifier: Apache-2.0
#include "document-adapter.h"
#include "hybrid_pq_cp_abe/document-signature.h"
#include "../../crypto/pqc-internal.h"
#include "../keys/signature-key-internal.h"
namespace document_signatures
{
    const Adapter *find(HCPABEDocumentFormat format)
    {
        // Document-specific encoding, revision rules and signature packaging stay
        // behind this registry. ABE framing does not inspect file extensions.
        static const Adapter adapters[] = {{HCPABE_DOCUMENT_PDF,
                                            pdf_signature_sign, pdf_signature_verify, pdf_signature_certificate}};
        for (const auto &adapter : adapters)
            if (adapter.format == format)
                return &adapter;
        return nullptr;
    }
}

extern "C"
{
    int user_profile_sign_document(HCPABEDocumentFormat format, const HCPABEUserProfile *profile,
                                   const unsigned char *cert, size_t cert_len, const unsigned char *const *chain, const size_t *lens, size_t count,
                                   const unsigned char *document, size_t document_len, unsigned char **out, size_t *size)
    {
        return document_signature_sign(format, signature_keys::profile_key(profile), cert, cert_len, chain, lens, count, document, document_len, out, size);
    }
    int document_signature_sign(HCPABEDocumentFormat format, const HCPABESignatureKey *key,
                                const unsigned char *cert, size_t cert_len, const unsigned char *const *chain, const size_t *lens, size_t count,
                                const unsigned char *document, size_t document_len, unsigned char **out, size_t *size)
    {
        const auto adapter = document_signatures::find(format);
        if (!adapter)
        {
            pqc::output(out, size);
            return HCPABE_ERR_UNSUPPORTED_FORMAT;
        }
        return adapter->sign(key, cert, cert_len, chain, lens, count, document, document_len, out, size);
    }
    int document_signature_verify(HCPABEDocumentFormat format, const unsigned char *document, size_t document_len,
                                  size_t index, const unsigned char *cert, size_t cert_len, uint64_t at, int current, int *algorithm)
    {
        const auto adapter = document_signatures::find(format);
        if (!adapter)
        {
            if (algorithm)
                *algorithm = -1;
            return HCPABE_ERR_UNSUPPORTED_FORMAT;
        }
        return adapter->verify(document, document_len, index, cert, cert_len, at, current, algorithm);
    }
    int document_signature_certificate(HCPABEDocumentFormat format, const unsigned char *document, size_t document_len,
                                       size_t index, unsigned char **cert, size_t *cert_len)
    {
        const auto adapter = document_signatures::find(format);
        if (!adapter)
        {
            pqc::output(cert, cert_len);
            return HCPABE_ERR_UNSUPPORTED_FORMAT;
        }
        return adapter->certificate(document, document_len, index, cert, cert_len);
    }
}
