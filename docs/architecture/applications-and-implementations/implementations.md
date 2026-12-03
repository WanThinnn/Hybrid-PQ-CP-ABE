---
title: Libraries and product integrations
icon: lucide/blocks
---

# Libraries and product integrations

[Applications and implementations overview](README.md)

## Public implementations and documented integrations

These projects demonstrate implemented ABE functionality. Cloudflare CIRCL is
a dependency used by this SDK; the other projects below are separate reference
implementations or integrations.

## Implementation directory

| Project | Concrete CP-ABE / policy-encryption evidence | Practical relevance and limits |
| --- | --- | --- |
| [Cloudflare CIRCL - TKN20](https://github.com/cloudflare/circl/tree/main/abe/cpabe/tkn20) | The Go package implements an IND-CCA2-secure CP-ABE variant of the construction by Junichi Tomida, Yuto Kawahara and Ryo Nishimaki (PKC 2020). See the [implementation notes](https://github.com/cloudflare/circl/blob/main/abe/cpabe/tkn20/tkn20.go) and [original paper](https://eprint.iacr.org/2019/966). | This SDK uses the vendored CIRCL implementation through its [Go FFI bridge](../../../bindings/ffi/circl), including the Go runtime used by the WebAssembly build. See the [scheme comparison](../scheme-comparison.md) and [Cloudflare Portunus deployment](applications.md#cloudflare-portunus-tls-key-access-at-the-edge). Portunus is a separate system, not a deployment of this SDK. |
| [OpenABE, Zeutro](https://github.com/zeutro/openabe) | The library provides CP-ABE and KP-ABE application interfaces, command-line tools, and C++ examples including `test_cp`. | A separate application-oriented ABE implementation for comparison of APIs and integration patterns. Its licensing and formats are separate from this SDK. |
| [Charm, Johns Hopkins ISI](https://github.com/JHUISI/charm/blob/dev/charm/schemes/abenc/abenc_bsw07.py) | The `CPabe_BSW07` module includes a runnable setup/keygen/encrypt/decrypt example with an attribute set and a Boolean ciphertext policy. | A research framework for implementing and evaluating constructions. The existence of example code is not evidence of a production deployment or a security audit. |
| [cpabe / libbswabe, Advanced Crypto Software Collection](https://acsc.cs.utexas.edu/cpabe/) | A CP-ABE library and four tools for setup, key generation, policy encryption and decryption, with a company-role sharing example. | A historical reference implementation and a useful teaching resource. The maintainers explicitly classify it as research-quality software rather than recommend it for applications requiring security. |
| [Cosmian KMS CoverCrypt integration](https://docs.cosmian.com/encrypt/covercrypt.html) | Vendor documentation shows master/user keys, encryption policies, KMS-based encryption/decryption, rekeying and policy editing. [KMS source](https://github.com/Cosmian/kms). | A documented product integration of access-policy encryption. It provides a useful comparison for authority lifecycle design; KMS functions are not automatically available through this SDK's CoverCrypt wrapper. See the parameter/profile limits above and the [Vault licensing guide](../../../plugins/vault/docs/licensing.md). |
