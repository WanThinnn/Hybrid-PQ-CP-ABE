---
title: Theory and standards
description: CP-ABE foundations, institutional specifications and algorithm papers.
icon: lucide/book-open-check
---

# Theory and standards

This section covers the cryptographic foundations of CP-ABE, relevant ETSI
specifications, NIST guidance and the research behind the SDK backends. For
libraries, deployed systems and the CPQA demo, see
[Applications and implementations](../applications-and-implementations/README.md).

## Why ABE belongs in this SDK

When an encrypted report must be readable by **Finance administrators**, the
sender can encrypt under a policy instead of naming every recipient. An
authority issues attribute keys; a matching recipient can decrypt even when
storage and transport are handled by another service. This is the SDK's reason
for combining ABE key protection with AES-GCM payload encryption.

ETSI documents this approach for personal-data protection in mobile, WLAN, IoT
and cloud scenarios. TS 103 458 addresses requirements and use cases; it is not
an algorithm specification. Its scope and clauses 4–7 provide application
context for policy-controlled encrypted data.
[ETSI TS 103 458 V1.1.1 (2018-06)](https://www.etsi.org/deliver/etsi_ts/103400_103499/103458/01.01.01_60/ts_103458v010101p.pdf)

ABE still needs trusted attribute issuance and key management. It cannot revoke
a plaintext copy already obtained by a recipient. See
[authority and keys](../../sdk/guides/authority-and-keys.md).

## Explore the references

| Page | Contents |
| --- | --- |
| [Standards and SDK mapping](standards.md) | ETSI specifications, NIST guidance, backend mapping and conformance limits. |
| [CP-ABE and CoverCrypt papers](papers.md) | Original CP-ABE, FAME, TKN20 and CoverCrypt publications, including the 2025 analysis. |
| [Cryptographic workflows](cryptographic-workflows.md) | Key setup, policy-bound encryption, decryption and signing workflows. |

See each page for its primary sources, assumptions and implementation scope.
