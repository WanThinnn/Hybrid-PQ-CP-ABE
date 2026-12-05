---
title: Key Exchange and Offline CRLs
icon: lucide/key-round
description: Default PKCS#8 signing keys, password-protected PKCS#12 identities and offline certificate revocation.
---

# Key exchange and offline CRLs

!!! warning "6.2.1-beta - source build only"
    These APIs, CLI commands and default PKCS#8 persistence belong to
    **6.2.1-beta**. Clone the updated source and build the native library and/or
    WASM runtime with its matching bindings. The public **6.2.0 SDK does not
    include them**. Updating Python/JS source alone cannot add these capabilities
    to a 6.2.0 binary. Earlier releases retain their original key format.

New signing keys use **unencrypted DER PKCS#8** by default. This applies to
`digital_signature_export_key`, Python `SignatureKey.export()`, JS `exportKey()`,
CLI `signature_keygen` and newly created profiles' `signing.key`.
These outputs contain private material; protect their storage.

## Supported profiles

| Format | Supported scope |
| --- | --- |
| PKCS#8 / RFC 5958 | DER PrivateKeyInfo or OneAsymmetricKey; all seven SDK signature algorithms |
| ML-DSA private keys / RFC 9881 | Import seed, expandedKey or both; export retained seed or expandedKey when no seed exists |
| Composite private keys / RFC 10073 | Original ML-DSA seed plus traditional component; P-384 uses ECPrivateKey with named curve and no publicKey field |
| Encrypted PKCS#8 | PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC on export; AES-128/192/256-CBC and SHA1/SHA256 PRFs on import |
| PKCS#12 / RFC 7292 | DER PFX v3, one key, its matching leaf and up to 16 additional certificates; password MAC is mandatory |
| PFX protection / RFC 9879 | Export PBES2 shrouded key bag and PBMAC1 with PBKDF2-HMAC-SHA256 / HMAC-SHA256; import also accepts RFC 7292 legacy SHA256/SHA1 MACs |
| CRLs / RFC 5280 | Offline DER v2 complete CRLs signed directly by the certificate issuer; all seven SDK signing algorithms |

PEM text, RC2/3DES PFX encryption, multiple private keys in one PFX, general
PKIX path discovery, delta/indirect/scoped CRLs and online OCSP are outside this
profile. Unknown critical constraints fail closed. CRL distribution-point
locators can be present but are never fetched; reason subsets or alternate CRL
issuers are rejected.

PKCS#8 attributes beyond an empty set are not imported. PFX certificates use the
SDK's existing restricted X.509 inspection profile; loading a container does not
enable additional certificate algorithms or general PKIX processing.

PBMAC1 passwords are UTF-8 bytes without a BOM, appended NUL or normalization,
including supplementary Unicode characters. Empty passwords are supported.
Legacy MAC import uses null-terminated UTF-16BE, including surrogate pairs for
OpenSSL compatibility. Direct password arguments remain byte-exact.

PFX exports use a fresh random **32-byte MAC salt**, a **32-byte MAC key**,
**PBKDF2-HMAC-SHA256**, and **HMAC-SHA256**. The default is **600,000 MAC
iterations**, configurable with Python `mac_iterations`, JS `macIterations`,
C `digital_signature_export_pkcs12_with_mac_iterations`, or CLI `--mac-iterations`.
The accepted iteration range is 1 to 1,000,000; use the default unless application
policy requires another value. PBMAC1 parameters explicitly encode `keyLength=32`
and the SHA256 PRF. Outer `MacData.macSalt` and `MacData.iterations` are compatibility
fields and are ignored for PBMAC1 verification. Legacy MACs use those outer fields.

Private-key encryption is unchanged: PBES2, PBKDF2-HMAC-SHA256 with **210,000
iterations**, and AES-256-CBC, with fresh 16-byte salt and IV. Imports are bounded
and MAC comparison is constant-time. Unsupported PBMAC1 algorithms, missing
keyLength, malformed parameters, incorrect passwords and MACs cause errors before
any private key is decrypted or imported. The supported PBMAC1 profile uses
SHA256 for both PRF and MAC; SHA512 variants are currently rejected.

## Legacy keys and providers

Imports continue accepting old `HCPASK01` SDK keys. An old pure ML-DSA key can be
exported using RFC 9881 expandedKey. An old composite key without its original
ML-DSA seed remains usable for signing, but exporting it as standard PKCS#8 or
PKCS#12 fails with `HCPABE_ERR_UNSUPPORTED_FORMAT`; a seed cannot be reconstructed
from the expanded key. Existing seedless composite profiles keep their original
internal encoding when necessary. Older SDK releases cannot read the new default
DER files.

CIRCL's internal key bridge expands ML-DSA seeds and derives public keys for
imports. Signing and verification continue using liboqs, with the existing
Crypto++/CIRCL traditional components. New key generation retains the seed and
does not replace a global RNG.

OpenSSL must support the selected algorithm/provider independently of the
container format. DER keys can be converted to PEM externally:

```sh
openssl pkey -inform DER -in signing.key -out signing.pem
```

## Python

```python
from pq_cp_abe import SignatureKey, RevocationStatus, verify_certificate_chain_with_crls

password = "strongPassword1234".encode("utf-8")
with SignatureKey.generate() as key:
    plain_der = key.export()  # PKCS#8 default
    protected_der = key.export_pkcs8(password=password)
    # certificate must contain this key's public key.
    pfx = key.export_pkcs12(certificate, password=password,
                          certificates=[intermediate, anchor], mac_iterations=600000)

with SignatureKey.from_pkcs8(protected_der, password=password) as imported:
    signature = imported.sign(b"message")

with SignatureKey.from_pkcs12(pfx, password=password) as identity:
    # identity.key is owned and closed by the context manager.
    leaf = identity.certificate
    additional_certs = identity.certificates  # bag order, not an authenticated trust path

state = verify_certificate_chain_with_crls(
    leaf, anchor, intermediates=[intermediate],
    crls=[leaf_issuer_crl, intermediate_issuer_crl], at=verification_time,
)
if state != RevocationStatus.GOOD:
    raise ValueError(f"Certificate not approved: {state.name}")
```

`export_pkcs8(password=None)` is plaintext. Passing `b""` requests encryption
with an empty password. `from_encoded` auto-detects plaintext PKCS#8 and legacy
SDK keys; use `from_pkcs8` for encrypted keys. PFX import checks the password MAC
before decrypting and verifies that the leaf matches the private key. Imported
certificates are not automatically trusted or reordered into a path.

## JavaScript / TypeScript

```js
import { SignatureKey, RevocationStatus } from './loader.mjs';

const password = new TextEncoder().encode('strongPassword1234');
const key = await SignatureKey.create({ native: abe.native });
try {
  const plainDer = key.exportKey();
  const protectedDer = key.exportPkcs8({ password });
  const pfx = key.exportPkcs12(certificate, { password, certificates: [intermediate, anchor], macIterations: 600000 });
  const identity = await SignatureKey.fromPkcs12(pfx, { password, native: abe.native });
  try {
    const state = identity.key.verifyCertificateChainWithCrls({
      leaf: identity.certificate, anchor, intermediates: [intermediate],
      crls: [leafIssuerCrl, intermediateIssuerCrl], at: verificationTime,
    });
    if (state !== RevocationStatus.GOOD) throw new Error('Certificate not approved');
  } finally { identity.key.close(); }
} finally { key.close(); }
```

`sdk.signatures` also provides `importPkcs8`, `importPkcs12`,
`checkCertificateCrl` and `verifyCertificateChainWithCrls`. An omitted/null
export password means plaintext PKCS#8; an empty Uint8Array enables encryption.

## C / C++ ABI

Use `digital_signature_export_pkcs8` / `import_pkcs8` and
`digital_signature_export_pkcs12` / `import_pkcs12`. The default exporter always
uses PBMAC1; `_with_mac_iterations` configures only its iteration count. There is
no legacy-MAC export switch. Byte outputs use
`freeBuffer`; wipe secret outputs first. Imported key handles use
`digital_signature_key_free`. PFX import returns the leaf and an additional
certificate buffer encoded as DER `SEQUENCE OF Certificate`, in bag order.
Initialize distinct output slots to NULL/0. Key import/export does not establish
certificate trust.

`signature_certificate_check_crl` checks one certificate against an issuer and
CRL; establish issuer trust separately. `signature_certificate_verify_chain_with_crls`
first applies the existing restricted chain validator, then checks one CRL for
each non-anchor edge in leaf-to-anchor order. For 16 intermediates, provide 17
CRLs. For a leaf that is itself the explicit anchor, provide no CRLs.

## Revocation decisions

| Result | Meaning |
| --- | --- |
| `UNKNOWN` / 0 | Missing CRL, no nextUpdate, or verification time outside thisUpdate ≤ time < nextUpdate |
| `GOOD` / 1 | Serial absent from a correctly signed, applicable, current complete CRL |
| `REVOKED` / 2 | Serial listed in that CRL |

Malformed CRLs, wrong issuers, missing cRLSign permission, invalid signatures,
unsupported scopes or invalid chains cause an error, with output status UNKNOWN.
An empty CRL entry is allowed in a chain and yields UNKNOWN. Aggregation gives
REVOKED precedence over UNKNOWN, then GOOD. Check both the C return code and
the status. Python/JS raise on a nonzero return code.

The application selects the verification time, supplies trusted anchors and
current CRLs, and decides whether UNKNOWN must block an operation. This API has
no persistent CRL-number rollback cache and does not prove trusted historical
signing time. Existing PDF verification and chain-only APIs keep their current
behavior; explicitly invoke CRL checking before approving a signer.

## CLI: native, Python and Node

All three CLIs use these commands and options:

```sh
pq-cp-abe signature_keygen mldsa87 signing.key signing.pub
pq-cp-abe signature_export_pkcs8 signing.key protected.der --password-file password.utf8
pq-cp-abe signature_import_pkcs8 protected.der recovered.key --password-file password.utf8
pq-cp-abe signature_export_pkcs12 signing.key leaf.der identity.p12 --password-file password.utf8 --mac-iterations 600000 --intermediate intermediate.der --intermediate root.der
pq-cp-abe signature_import_pkcs12 identity.p12 recovered.key recovered-leaf.der additional-chain.der --password-file password.utf8
pq-cp-abe certificate_check_crl leaf.der intermediate.der intermediate.crl --at 1796000000
pq-cp-abe certificate_verify_chain_crls leaf.der root.der --intermediate intermediate.der --crl intermediate.crl --crl root.crl --at 1796000000
```

Password files supply only their first UTF-8 line. The CLI removes its LF or
CRLF line ending and ignores subsequent lines, matching the usual OpenSSL
password-file behavior. Spaces and all other password bytes are preserved;
there is no general whitespace trimming. The first-line password is limited to
1024 bytes after removing its line ending. Direct C/Python/JS password arguments
remain byte-exact and are not trimmed. PKCS#12 requires
`--password-file`; an empty file means an empty password. PKCS#8 export without
that option is plaintext. Import commands produce plaintext PKCS#8 default keys.
Output paths must be new. `additional-chain.der` is a DER SEQUENCE OF additional
certificates, not a concatenated PEM chain. For missing chain CRLs, pass `--crl -`.
CRL command exit codes are 0 GOOD, 2 UNKNOWN, 3 REVOKED, and 1 processing/error.
No command downloads CRLs or contacts an OCSP responder.

Earlier development builds read the whole password file, including line endings.
If such a build produced an encrypted key using a password containing a newline,
use the direct API with those original exact bytes to open and re-export it.
The corrected CLI does not retry a different password interpretation silently.

## Interoperability and regression tests

Test fixtures in `tests/fixtures/rfc9879/` contain the original Appendix A vectors
and their decoded SHA256 hashes. A.1 must verify; A.4/A.5/A.6 must fail. A.2/A.3
exercise unsupported SHA512 profiles and must fail closed. These MAC-only checks
do not expand the SDK's supported private-key/X.509 algorithm set.

On Windows, Linux and macOS, build once with `make`, then run **`make tests`**.
The normal build prepares the PFX harness alongside the SDK; the test command
does not build or clean artifacts. It runs the native suite, Python security
acceptance, CLI password tests, JS source/ABI checks and the RFC/OpenSSL PFX suite.
`make test` is an equivalent alias. `make test-pfx-interop` remains available to
run only the prebuilt PFX harness. Python and Node.js are required. OpenSSL is
optional for everyone cloning the repository: `configure` checks its availability;
missing OpenSSL or missing ML-DSA/PBMAC1 support produces an explicit `[SKIP]`
for interoperability tests, while SDK/RFC tests and the remaining suite continue.
With a capable OpenSSL (3.6+), tests verify SDK PFX MACs without `-nomacver`
and import OpenSSL PBMAC1 and legacy MAC PFX files. Release CI sets
`HCPABE_REQUIRE_OPENSSL_TESTS=1` so these external checks cannot be skipped.
Python wheel CI also requires this capability and repeats offline-PKI acceptance
against the installed/repaired wheel. WASM release and npm packaging run real
OpenSSL PKCS#8/PFX exchange against their runtime, extracted SDK and installed
package. Missing ML-DSA/PBMAC1 support fails those CI jobs before artifact upload.
Tests cover
Unicode, wrong passwords, tampering, ignored outer parameters and missing
keyLength. Re-run after changing the source; SDK-only round trips are not a
substitute for this external check.

Manual inspection of an SDK export:

```sh
openssl pkcs12 -in identity.p12 -info -noout -passin file:password.utf8
```

Generate an OpenSSL reference PFX using `-pbmac1_pbkdf2 -pbmac1_pbkdf2_md SHA256`.
PBMAC1 is a password-based symmetric integrity mechanism, not a new
post-quantum signature algorithm. ML-DSA, private-key encoding and X.509 are
unchanged by this MAC upgrade.

The format references are [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html),
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html),
[RFC 7292](https://www.rfc-editor.org/rfc/rfc7292.html),
[RFC 9879](https://www.rfc-editor.org/rfc/rfc9879.html), and
[RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html).
