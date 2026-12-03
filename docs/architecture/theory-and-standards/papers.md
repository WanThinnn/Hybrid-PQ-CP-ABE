---
title: CP-ABE and CoverCrypt papers
icon: lucide/scroll-text
---

# CP-ABE and CoverCrypt papers

[Theory and standards overview](README.md)

## Foundational CP-ABE papers

| Paper | Contribution | Relationship to this SDK |
| --- | --- | --- |
| John Bethencourt, Amit Sahai and Brent Waters, [Ciphertext-Policy Attribute-Based Encryption](https://www.cs.ucla.edu/~sahai/work/web/2007%20Publications/SSP2007.pdf), IEEE Symposium on Security and Privacy, 2007 | The foundational CP-ABE construction: attribute-associated private keys and policies attached to ciphertexts. [Publisher DOI](https://doi.org/10.1109/SP.2007.11). | Explains the CP-ABE model; the SDK's AC17 backend is FAME, not a claim to implement BSW07. |
| Shashank Agrawal and Melissa Chase, [FAME: Fast Attribute-based Message Encryption](https://eprint.iacr.org/2017/807), ACM CCS 2017 | Efficient CP-ABE and KP-ABE constructions, with implementations and evaluation. | Research lineage of the SDK's AC17 (FAME) CP-ABE backend and the ETSI mapping above. The paper's security result must be read with its assumptions and the actual implementation choices. |
| Junichi Tomida, Yuto Kawahara and Ryo Nishimaki, [Fast, Compact, and Expressive Attribute-Based Encryption](https://eprint.iacr.org/2019/966), PKC 2020 | CP/KP constructions addressing expressive policies, compactness and efficient decryption, with benchmarks. | Research lineage of the CIRCL TKN20 implementation used here. [CIRCL's implementation notes](https://github.com/cloudflare/circl/blob/main/abe/cpabe/tkn20/tkn20.go) describe its IND-CCA2-secure variant; the SDK's supported policy syntax and wire format remain separate contracts. |


## CoverCrypt research papers

The [2025 CoverCrypt security analysis](https://eprint.iacr.org/2025/544)
connects the hybrid construction to ETSI TS 104 015. The original 2023 paper
provides its earlier research foundation. Both references below link to their
IACR publication records.

| Paper | What it contributes | Connection to this SDK |
| --- | --- | --- |
| Theophile Brezot, Paola de Perthuis and David Pointcheval, [Covercrypt: an Efficient Early-Abort KEM for Hidden Access Policies with Traceability from the DDH and LWE](https://eprint.iacr.org/2023/836), ESORICS 2023 | A subset-cover-based construction for access-policy key encapsulation, combining classical and post-quantum assumptions, hidden target sets and tracing capabilities. | The research basis cited by the vendored implementation and by ETSI TS 104 015. |
| Theophile Brezot, Chloe Hebant, Paola de Perthuis and David Pointcheval, [Security Analysis of Covercrypt: A Quantum-Safe Hybrid Key Encapsulation Mechanism for Hidden Access Policies](https://eprint.iacr.org/2025/544), 2025 preprint | Formal analysis of a generic construction applied to CoverCrypt with ECDH and ML-KEM, addressing chosen-ciphertext security, anonymity and traceability in the ETSI TS 104 015 context. | Additional security-analysis literature for the modern hybrid construction. Its publication record identifies it as a preprint, distinct from the original 2023 construction. |

These papers are the appropriate sources for the cryptographic construction
and its security models; the [Cosmian KMS integration reference](../applications-and-implementations/implementations.md) is the source for
product integration and lifecycle examples. Their results depend on the stated
assumptions, construction and parameters. Relate them to the SDK using the
[CoverCrypt parameter discussion](standards.md#mapping-the-sdk-backends) and the
[scheme comparison](../scheme-comparison.md), rather than treating a paper's proof
as an audit of the C/Rust bridge, Vault plugin or cloud application. In
particular, the paper's tracing capability does not establish an exposed SDK
tracing API, and hidden policies do not imply hidden application metadata.
