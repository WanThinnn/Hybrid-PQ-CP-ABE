---
title: Standards and references
description: Why the SDK uses ABE, relevant ETSI specifications, and the limits of its AC17 (FAME) and CoverCrypt standards mapping.
icon: lucide/book-open-check
---

# Standards and references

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
[authority and keys](../sdk/guides/authority-and-keys.md).

## Relevant ETSI specifications

| Specification | What it contributes | Connection to this project |
| --- | --- | --- |
| [TS 103 458 V1.1.1, 2018-06](https://www.etsi.org/deliver/etsi_ts/103400_103499/103458/01.01.01_60/ts_103458v010101p.pdf) | Application requirements for protecting personal data with ABE | Motivation for policy-controlled sharing and authenticated data |
| [TS 103 532 V1.1.1, 2018-03](https://www.etsi.org/deliver/etsi_ts/103500_103599/103532/01.01.01_60/ts_103532v010101p.pdf) | CP/KP attribute-based cryptographic mechanisms and access-control protocols | AC17 (FAME) shares the FAME research lineage; see below |
| [TS 104 015 V1.1.1, 2025-02](https://www.etsi.org/deliver/etsi_ts/104000_104099/104015/01.01.01_60/ts_104015v010101p.pdf) | Hybrid key encapsulation with hidden access policies | CoverCrypt-related design; exact parameters require separate comparison |

These are versioned **ETSI Technical Specifications**. Citing them does not
establish EU legal compliance, ETSI certification or SDK conformance. The project
has not completed a clause-by-clause conformance or interoperability assessment.

## Mapping the SDK backends

**AC17 (FAME).** TS 103 532 §4.2.3 specifies CP-FAME-KEM and KP-FAME-KEM;
Annex E cites Agrawal–Chase's 2017 FAME paper. The vendored
[AC17 (FAME) implementation](../../vendor/rabe/src/schemes/ac17/mod.rs) identifies the
same paper. The SDK exposes the CP-ABE branch. This supports a shared algorithm
family, not a claim that its group/hash choices, key encoding, ciphertext format
or protocols implement the ETSI profile.
[TS 103 532, §4.2.3 and Annex E](https://www.etsi.org/deliver/etsi_ts/103500_103599/103532/01.01.01_60/ts_103532v010101p.pdf)

**CoverCrypt.** TS 104 015 cites the Covercrypt ESORICS 2023 paper in §2.2
reference [i.1]. Clauses 5–7 describe HTKEMAC, dimension-based access structures
and key/encapsulation interfaces. Policies use qualified attributes, conjunctions
and disjunctions within that structure; this is not unrestricted Boolean ABE.
Traceability is optional (§4.2.2); it is not a tracing API promised by this SDK.
[TS 104 015](https://www.etsi.org/deliver/etsi_ts/104000_104099/104015/01.01.01_60/ts_104015v010101p.pdf)

!!! note "The current build is not an exact listed parameter set"
    TS 104 015 §5.2 lists Curve25519 with ML-KEM-512; ML-KEM-768 is paired with
    P-384 or Curve448. The SDK's [CoverCrypt build manifest](../../bindings/ffi/covercrypt/Cargo.toml)
    enables `curve25519` and `mlkem-768`. Shared primitives/design do not establish
    a match to a listed parameter set. Hidden-policy security in the specification
    also does not mean every SDK header or application metadata field is hidden.

**TKN20.** This page makes no mapping of TKN20 to these three ETSI specifications.
It remains a separate classical ABE backend; see [Compare schemes](scheme-comparison.md).

## Why signatures accompany encryption

TS 103 458 Table 6.8, requirements IoT#31–32 address contributor
identification/authentication and data integrity. The accompanying comment gives
digital signatures in a ciphertext structure as an example. This motivates a
separate authentication layer; it does not prescribe this SDK's signed payload,
PDF/CMS adapter, algorithm choice or signing order.
[TS 103 458, Table 6.8](https://www.etsi.org/deliver/etsi_ts/103400_103499/103458/01.01.01_60/ts_103458v010101p.pdf#page=22)

In the SDK, ABE controls decryption, while signatures authenticate the selected
message/document/envelope. Adding ML-DSA does not make AC17 (FAME)/TKN20 confidentiality
post-quantum. See [sign and verify](../sdk/guides/sign-and-verify.md),
[PDF signing](../post-quantum-digital-signature/README.md) and the
[SDK wire-format contracts](../native/parameters.md).

Source versions checked: **1 December 2026**. Links above point to the official
ETSI PDFs, not third-party previews. Implementation links identify the local
evidence used for the mapping; this page is not a conformance report.
