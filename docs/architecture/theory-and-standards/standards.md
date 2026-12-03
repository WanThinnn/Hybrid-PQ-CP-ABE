---
title: Standards and SDK mapping
icon: lucide/badge-check
---

# Standards and SDK mapping

[Theory and standards overview](README.md)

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
[AC17 (FAME) implementation](../../../vendor/rabe/src/schemes/ac17/mod.rs) identifies the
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
    P-384 or Curve448. The SDK's [CoverCrypt build manifest](../../../bindings/ffi/covercrypt/Cargo.toml)
    enables `curve25519` and `mlkem-768`. Shared primitives/design do not establish
    a match to a listed parameter set. Hidden-policy security in the specification
    also does not mean every SDK header or application metadata field is hidden.

**TKN20.** The SDK uses the CP-ABE implementation in **Cloudflare CIRCL** through
its Go FFI bridge. See [Cloudflare CIRCL and the SDK integration](../applications-and-implementations/implementations.md#implementation-directory)
and the [original PKC 2020 paper](https://eprint.iacr.org/2019/966).
This page makes no mapping of TKN20 to these three ETSI specifications.
It remains a classical ABE backend; see [Compare schemes](../scheme-comparison.md).
## Why signatures accompany encryption

TS 103 458 Table 6.8, requirements IoT#31–32 address contributor
identification/authentication and data integrity. The accompanying comment gives
digital signatures in a ciphertext structure as an example. This motivates a
separate authentication layer; it does not prescribe this SDK's signed payload,
PDF/CMS adapter, algorithm choice or signing order.
[TS 103 458, Table 6.8](https://www.etsi.org/deliver/etsi_ts/103400_103499/103458/01.01.01_60/ts_103458v010101p.pdf#page=22)

In the SDK, ABE controls decryption, while signatures authenticate the selected
message/document/envelope. Adding ML-DSA does not make AC17 (FAME)/TKN20 confidentiality
post-quantum. See [sign and verify](../../sdk/guides/sign-and-verify.md),
[PDF signing](../../post-quantum-digital-signature/README.md) and the
[SDK wire-format contracts](../../native/parameters.md).
## Institutional references and additional use cases

These sources provide a basis for evaluating the design, rather than a claim
that this SDK has been approved by the issuing organization.

| Primary source | What it documents | How to use the reference |
| --- | --- | --- |
| [NIST IR 8450, Overview and Considerations of Access Control Based on Attribute Encryption](https://csrc.nist.gov/pubs/ir/8450/upd1/final), September 2023, updated December 2023 | ABE concepts, CP-ABE/KP-ABE distinctions, and access control in distributed environments including cloud and IoT. Section 4.1 explains the CP-ABE owner/authority/user/storage flow. | Supports the motivation for cryptographic access control and the need for attribute issuance and key-management infrastructure. It is an overview report, not a FIPS validation of an ABE implementation. |
| [ETSI TS 103 485 V1.1.1, Mechanisms for privacy assurance and verification](https://www.etsi.org/deliver/etsi_ts/103400_103499/103485/01.01.01_60/ts_103485v010101p.pdf), Annex A.3.2 | Explains CP-ABE with attribute sets, Boolean/threshold policies and implicit authorization through decryption. | Useful for explaining why moving a ciphertext to another storage service does not, by itself, grant decryption rights. The SDK does not claim every policy operator described in this specification. |
| [ETSI TS 103 964 V1.1.1, A Verifiable Credentials extension using Attribute-Based Encryption](https://www.etsi.org/deliver/etsi_ts/103900_103999/103964/01.01.01_60/ts_103964v010101p.pdf), February 2025 | An ABE challenge/response authorization method combined with verifiable credentials; Annex A describes a CP-ABE construction. | Demonstrates an authorization application beyond encrypted file storage. This SDK does not thereby implement the document's credential protocol, JWE format or reference points. |
