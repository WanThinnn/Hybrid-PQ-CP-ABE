---
title: Cloud-Policy-Quantum-Access demo
icon: lucide/cloud
---

# Cloud-Policy-Quantum-Access demo

[Applications and implementations overview](README.md)

## SDK application example: Cloud-Policy-Quantum-Access

[Cloud-Policy-Quantum-Access (CPQA)](https://github.com/WanThinnn/Cloud-Policy-Quantum-Access)
is a related project maintained by the SDK author. It demonstrates a cloud
document-sharing and access-control application consuming the Hybrid-PQ-CP-ABE
native library and matching Vault plugin. It is an integration example, not
independent adoption evidence or a conformance certification.

### Demo screenshots

The following screenshots show the CPQA demo interface. They illustrate the
application workflow; they are not security-test results or deployment guarantees.

#### Application home page

![CPQA home page with login, document navigation and admin panel entry points](../img/image.png){ loading=lazy }

The home page introduces the application and provides entry points for signing
in, browsing documents and opening the administration panel.

#### Administration dashboard

![CPQA dashboard with user, policy and document summaries](../img/image-2.png){ loading=lazy }

The dashboard brings together user management, attribute and policy management,
documents and system administration.

#### Document management

![CPQA document manager with folder navigation, upload, preview and download actions](../img/image-4.png){ loading=lazy }

The document view provides folder navigation and file operations, including
upload, preview and download, alongside the application's ABAC and encryption flow.

#### PDF preview

![CPQA PDF preview dialog with document viewer and download action](../img/image-3.png){ loading=lazy }

The preview dialog shows a PDF returned through the application's authorized
read path. See the flow below for how authorization and decryption relate.

### What the application combines

| Application layer | Documented responsibility | SDK connection |
| --- | --- | --- |
| Django / Django REST Framework | Authentication, file operations, user attributes, policy management and metadata | Calls the configured crypto service; CP-ABE does not replace the web application's authorization checks. |
| PyCasbin ABAC | Decides whether a user may perform an application operation | Attribute policies must be compiled into the ABE backend's supported grammar without silently dropping conditions. |
| Native library / Vault ABE plugin | Policy-bound key protection and authorized decryption | Uses AC17 (FAME), TKN20 or configured CoverCrypt through upstream interfaces. Vault and the native library are built from the same source checkout. |
| AES-256-GCM envelope encryption | Encrypts file content using a per-file data-encryption key (DEK) | ABE protects the DEK; it does not perform expensive public-key encryption over the entire file. |
| Cloud storage and PostgreSQL | Stores ciphertext objects and application metadata | The project documents Supabase Storage, S3/MinIO, GCS and local storage adapters. Storage integration is distinct from ABE authority management. |
| Redis and Vault runtime identity | Caching and controlled access to key-management operations | Production guidance separates application runtime permissions from operator setup, unseal and authority-management permissions. |
| Signing / transport layers | Document or envelope signatures and transport protection | ML-DSA signing and hybrid TLS are separate from ABE confidentiality; classical AC17/TKN20 encryption does not become post-quantum merely by enabling either layer. |

### Upload and authorized read

1. An administrator defines the application's attribute catalog and assigns
   user attributes. For CoverCrypt, CPQA derives and validates authority
   dimensions from its supported database schema.
2. On upload, the application validates the requested sharing policy and
   encrypts the file with a random AES-GCM DEK. The configured ABE backend
   protects that DEK under the compiled policy; signatures can protect the
   associated content/envelope according to configuration.
3. Ciphertext goes to the selected storage backend; the application records
   the policy and crypto metadata needed to interpret the file version.
4. On download or preview, application authorization runs first. The trusted
   crypto service then uses the applicable attribute key or Vault operation
   to recover the DEK and decrypt the file for the authorized request.
5. Attribute changes, cache invalidation, authority revision/fingerprint checks
   and historical keysets must remain coordinated. Keeping old ciphertext
   readable after authority rotation requires the appropriate retained authority.

This is a server-mediated file-access design: the documented download path
handles plaintext in trusted application/crypto services. Do not describe it
as confidentiality against a compromised Django server or an administrator
controlling the authority. User-side signing or a Crypto Agent is a separate
property and does not by itself establish client-only file decryption.

### Integration details worth studying

- **Source-built artifacts:** Docker obtains the upstream SDK source and builds
  the library/plugin together. The source-build guide says it follows upstream
  default-branch HEAD and records the resolved commit/version in `source.env`;
  it is not a fixed SDK-version dependency. Record that manifest when reproducing
  a deployment, and check older contract notes against the actual built revision.
- **CoverCrypt policy compilation:** setup dimensions, user-attribute mapping
  and ciphertext policies are separate concerns. The lifecycle guide documents
  a bounded positive policy subset and rejection of unsupported expressions.
  It also documents privileged bypass versus strict-policy behavior, so an
  application's policy promise must match the selected mode.
- **Vault production boundary:** the runtime guide documents a restricted
  `cpqa-runtime` identity. Internal `decrypt_with_attributes` can keep user-key
  operations inside Vault; older/exported-key paths require an explicit
  operational choice. The general README is not a guarantee that every mode
  has the same key-exposure properties.
- **Reproducible checks:** the source-build guide describes `crypto-test` and
  `tests/smoke_crypto_image.py` for native/plugin tests and signed/unsigned
  allow/deny paths. These are documented checks to run, not results newly
  established by this references update.

### Project documentation and entry points

| Read next | Purpose |
| --- | --- |
| [README and quick start](https://github.com/WanThinnn/Cloud-Policy-Quantum-Access/blob/main/README.md) | Application overview, environment preparation and Docker startup; deployment requirements depend on the chosen TLS and storage configuration. |
| [Project specifications](https://github.com/WanThinnn/Cloud-Policy-Quantum-Access/blob/main/docs/en/project-specs-en.md) | User, policy, file/version and metadata model. |
| [API specifications and workflows](https://github.com/WanThinnn/Cloud-Policy-Quantum-Access/blob/main/docs/en/api-specs-en.md) | Authentication, ABAC checks and the envelope-encryption request flow. |
| [Building the SDK and Vault plugin from source](https://github.com/WanThinnn/Cloud-Policy-Quantum-Access/blob/main/docs/en/crypto-source-build.md) | Source selection, artifact synchronization, recorded build metadata and integration-test commands. |
| [CoverCrypt configuration lifecycle](https://github.com/WanThinnn/Cloud-Policy-Quantum-Access/blob/main/docs/en/covercrypt-configuration-lifecycle.md) | Schema-derived dimensions, policy subset, authority initialization, rotation and historical reads. |
| [Vault runtime identity](https://github.com/WanThinnn/Cloud-Policy-Quantum-Access/blob/main/docs/en/vault-runtime.md) | Least-privilege runtime access, operator separation, backup and recovery checks. |
| [Crypto Agent setup](https://github.com/WanThinnn/Cloud-Policy-Quantum-Access/blob/main/docs/en/crypto-agent-setup.md) | Optional device-side signing integration and its separate trust boundary. |

### What the example establishes

CPQA shows how this SDK can fit into a cloud application: attribute management,
application authorization, ABE-protected DEKs, encrypted storage, signatures and
key lifecycle operations. Its documentation does not establish independent
security auditing, production readiness for every configuration, formal
zero-trust guarantees or certification. Production evaluation must also account
for the [included third-party license terms](../../../NOTICE.md), including
CoverCrypt's production-use conditions where applicable.

Sources and application documentation reviewed: **3 December 2026**. External
references use institutional publications, original papers or project-owned
documentation/code. CPQA descriptions were checked against its local README
and English docs; the GitHub links identify the corresponding public document
paths. Older version-specific CPQA contract notes are historical evidence, not
a promise about every moving-HEAD SDK build. No CPQA deployment or end-to-end
security audit was performed for this documentation update.
