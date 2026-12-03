---
title: CP-ABE application research
icon: lucide/flask-conical
---

# CP-ABE application research
[Applications and implementations overview](README.md)

## SDK application: Cloud-Policy-Quantum-Access

[Cloud-Policy-Quantum-Access (CPQA)](https://github.com/WanThinnn/Cloud-Policy-Quantum-Access)
is a cloud file-sharing application by the SDK author. It combines Django and
PyCasbin ABAC with this SDK's native library and Vault plugin: ABE protects
per-file data-encryption keys, while AES-256-GCM encrypts file content stored
in the configured cloud backend. Its documented access path is server-mediated.

See the [CPQA application detail](cloud-policy-quantum-access.md) for the
architecture, upload/download flow, key lifecycle and project documentation.



## Application research using CP-ABE

These examples distinguish a published infrastructure deployment, research
prototypes and CPQA, a related application using this SDK.

### Cloudflare Portunus: TLS key access at the edge

[Portunus: Re-imagining Access Control in Distributed Systems](https://www.usenix.org/conference/atc23/presentation/ladd),
USENIX ATC 2023, describes Cloudflare's cryptographic storage and access-control
system for TLS private keys at its edge. The authors report a deployed system,
making this a concrete infrastructure example rather than only a library demo.

Customer policies determine which servers may recover a TLS key. Servers
receive ABE keys bound to their attributes, and protected TLS keys can be
replicated without granting every server permission to use them. A request
reaching an unauthorized server is forwarded to an authorized one. This
addresses latency and geographic access restrictions without requiring a
central authorization round trip for every key use.

Section 3.2.6 of the [paper](https://www.usenix.org/system/files/atc23-ladd.pdf)
identifies a fully CCA-secure hybrid encryption construction based on **TKN20**
and its open-source implementation in **CIRCL**. Section 3.2.13 explains the
key-encapsulation and symmetric-encryption composition. These are direct
references for the link between TKN20, CIRCL and Portunus.

The SDK uses CIRCL's TKN20 implementation; it does not reproduce Portunus's
complete infrastructure, operational policy system or TLS routing design.
Deployment observations here are attributed to the 2023 publication, rather
than asserted as a current inventory of Cloudflare services.


### Cloud electronic health records

Suhair Alshehri, Stanislaw Radziszowski and Rajendra K. Raj's
[Designing a Secure Cloud-Based EHR System using Ciphertext-Policy Attribute-Based Encryption](https://www.cs.rit.edu/~spr/PUBL/ehr11.pdf)
studies encrypted health-record access based on healthcare-provider attributes.
It is a direct application example of using CP-ABE to control access to records
held in cloud storage. The architectural lesson is to separate storage from
the authority that issues attribute keys. A proposed system design is not
evidence of healthcare regulatory compliance or an operational clinical rollout.

### Social sharing: Persona

[Persona: An Online Social Network with User-Defined Privacy](https://www.cs.umd.edu/projects/persona/persona.pdf),
Randy Baden, Adam Bender, Neil Spring, Bobby Bhattacharjee and Daniel Starin,
ACM SIGCOMM 2009, uses ABE to let users define who can read private content.
The paper describes an implementation, browser-side processing and performance
evaluation. Its cryptographic policy approach illustrates sharing with groups
without entrusting every storage intermediary with plaintext. Its replication
of social-network application functionality must not be described as Facebook
having adopted CP-ABE.

### Revocation: PIRATTE

Sonia Jahid and Nikita Borisov's
[PIRATTE: Proxy-based Immediate Revocation of ATTribute-based Encryption](https://arxiv.org/abs/1208.4877),
2012 preprint, extends BSW-style CP-ABE with a proxy participating in decryption
and presents a social-network prototype. It is relevant because revocation is
an architectural problem, not simply deleting an attribute row in a database.
Its additional proxy trust and availability assumptions matter. CPQA cache
invalidation and this SDK's ordinary ABE operations do not implement PIRATTE,
and cannot revoke plaintext or keys already copied outside their trust boundary.
