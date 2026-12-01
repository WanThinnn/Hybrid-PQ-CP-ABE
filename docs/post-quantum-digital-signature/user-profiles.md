---
title: User profiles
icon: lucide/contact-round
---

# User profiles

This page keeps profile semantics and runnable profile/server workflows together
so you do not need to jump between a guide and a separate example page. See the
[PDF signing guide](README.md) for document-format details.

A user profile manages an ABE user decryption key and an independently generated
user signing keypair. The authority/server signing pair created by setup is
separate. Neither the ABE master key nor the server signing private key belongs
in a user profile. Create profiles on the user's device.

## Files and ownership

| File | Contents |
| --- | --- |
| `user.key` | ABE user key, using the existing Base64 file encoding |
| `signing.key` | SDK versioned private signing key, including its public key |
| `signing-public.key` | Raw public signing key; safe to distribute independently |
| `profile.meta` | Version and explicit signature algorithm selector |

The API takes the buffer from `abe.keygen` (native `genkeyBuffer`), writes its
Base64 file representation, and decodes that representation on load. It does
not change ABE key semantics. Do not pass an already encoded key file or an ABE
master key as the buffer. ABE key structure and attributes are checked by the ABE
backend when used, not certified by profile loading.

All seven signature algorithms in `crypto-params.h` are supported. No additional
wrapping key, password, or server key is generated. Secret files are unencrypted
and rely on filesystem protection. Native Windows creation sets a protected DACL
for the process user, inherited by files; POSIX uses a new directory with mode
0700 and files with mode 0600 (subject to a stricter umask). Backup/transfer tools
must preserve or reapply appropriate permissions. Loading does not repair ACLs
of a copied profile. A profile is not a certificate or a proof of identity.

Creation refuses any existing destination. Failure removes only known files
from the directory created by that call. The completion marker is written last;
there is no promise of a crash-atomic filesystem transaction. File reads are
bounded, reject final-component symlinks/reparse points, and signing public and
private components must pass a signing/verification consistency check. Keep
parent directories trusted; do not load attacker-controlled profile files.

## Native API

Include `hybrid_pq_cp_abe/user-profile.h` (also included by the ABE umbrella):

- `user_profile_create`: copy an existing ABE user key and generate a new user
  signing pair in a new profile directory.
- `user_profile_load` / `user_profile_free`: load once into an owned opaque handle
  and release it once. Do not free during a call or use a freed handle.
- `user_profile_public_key`: retrieve the selector and raw public key.
- `user_profile_sign`: sign bytes with the user key, optionally with a context.
- `user_profile_decrypt`: use the ABE key with existing decrypt-buffer semantics.
- `user_profile_decrypt_and_verify`: use the ABE key and a separately supplied
  server verification key with the existing signed-payload semantics.

Byte outputs are freed with `freeBuffer`. Private key buffers owned by a profile
and temporary serialization buffers are wiped on destruction. No claim is made
that every temporary inside the crypto backends is erased.

## Python

Requires a native library containing the new profile exports. Older libraries
can still be imported; profile operations report a capability error.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from pq_cp_abe import PqCpAbe, Scheme, UserProfile, SignatureKey, SignatureAlgorithm

abe = PqCpAbe(scheme=Scheme.AC17)
authority = abe.setup()
# The authority issues only the ABE key; the client creates its signer locally.
abe_user_key = abe.keygen(authority.master_secret_key, "finance admin")
with TemporaryDirectory() as directory:
    profile_path = Path(directory) / "alice-profile"
    with UserProfile.create(profile_path, abe_user_key,
                            SignatureAlgorithm.ML_DSA_65_ED25519) as user:
        message, context = b"user approval", b"approval-v1"
        signature, public_key = user.sign(message, context=context), user.public_key
        assert SignatureKey.verify(message, signature, public_key, user.algorithm, context=context)
    ciphertext = abe.encrypt(authority.public_key, b"private report", "finance and admin")
    with UserProfile(profile_path) as user:
        assert user.decrypt(ciphertext) == b"private report"
```

`sign` returns a detached signature by design. For embedded PDF/CMS workflows,
use `profile.sign_document` / `profile.signDocument`, or the profile
`encrypt_and_sign_document` / `encryptAndSignDocument` methods together with a certificate matching the profile signing key. The
profile object itself stores the ABE key and signing keypair, not the X.509
certificate. The Python wrapper serializes its own calls and `close`; native C
callers are responsible for the lifetime contract.

## JavaScript / TypeScript

```js
import { PqCpAbe, Scheme, UserProfile, SignatureKey, SignatureAlgorithm } from '@wanthinnn/pq-cp-abe';
const abe = await PqCpAbe.create({ scheme: Scheme.AC17 });
const authority = abe.setup();
const abeUserKey = abe.keygen({ masterSecretKey: authority.masterSecretKey, attributes: 'finance admin' });
const user = await UserProfile.create({ native: abe.native, directory: '/alice-profile', abeUserKey,
  algorithm: SignatureAlgorithm.ML_DSA_65_ED25519 });
const verifier = new SignatureKey(abe.native, { verificationOnly: true });
try {
  const message = new TextEncoder().encode('user approval');
  const signature = user.sign(message);
  console.assert(verifier.verify({ message, signature, publicKey: user.publicKey, algorithm: user.algorithm }));
} finally { user.close(); verifier.close(); }
const ciphertext = abe.encrypt({ publicKey: authority.publicKey, plaintext: new TextEncoder().encode('private report'),
  policy: 'finance and admin' });
const reloaded = await UserProfile.load('/alice-profile', { native: abe.native });
try { console.assert(new TextDecoder().decode(reloaded.decrypt(ciphertext)) === 'private report'); }
finally { reloaded.close(); }
```

JavaScript profile paths are in the selected WASM runtime, not the host filesystem.
Loading in that same runtime preserves credentials; a fresh runtime/browser reload
requires explicit protected persistence/restoration by the application.

`abe.keygen_with_signing` / `abe.keygenWithSigning` return an in-memory user signer;
profile creation generates its own independent signing pair instead. Choose one
provisioning route; do not call both expecting them to share a signing identity.
Both routes generate secrets in the calling process. Attributes authorize ABE
decryption; certificate enrollment/application checks establish signing identity.

## Persisted profile workflow

The shorter snippets above show the profile API in isolation. A typical user-side
flow is:

1. Receive an ABE user key from the TA.
2. Create the profile locally so the signing identity is generated on the user's device.
3. Enroll the profile's public key/CSR.
4. Reopen the same profile later to sign or decrypt.

Continuing from the Python `abe_user_key` above:

```python
from pathlib import Path
import time

with UserProfile.create(
    "finance-user",
    abe_user_key,
    SignatureAlgorithm.ML_DSA_87,
) as profile:
    csr = profile.csr("CN=Finance approver")
    Path("finance-user.csr").write_bytes(csr)

    approval = profile.sign(
        b"approval",
        context=b"approval-v1",
    )

    assert SignatureKey.verify(
        b"approval",
        approval,
        profile.public_key,
        profile.algorithm,
        context=b"approval-v1",
    )

# Later, in the same user's protected environment:
with UserProfile("finance-user") as profile:
    now = int(time.time())
    certificate = profile.certificate(
        "CN=Local demo",
        not_before=now - 60,
        not_after=now + 3600,
    )

    signed_pdf = profile.sign_document(
        Path("input.pdf").read_bytes(),
        certificate,
    )

    Path("profile-signed.pdf").write_bytes(signed_pdf)
```

JavaScript / TypeScript uses the same profile lifecycle:

```js
const profile = await UserProfile.create({
  native: abe.native,
  directory: '/finance-user',
  abeUserKey,
  algorithm: SignatureAlgorithm.ML_DSA_87,
});

try {
  const now = Math.floor(Date.now() / 1000);
  const certificate = profile.certificate({
    subject: 'CN=Finance approver',
    notBefore: now - 60,
    notAfter: now + 3600,
  });

  const signedPdf = profile.signDocument(
    new Uint8Array(await readFile('input.pdf')),
    certificate,
  );

  await writeFile('profile-signed.pdf', signedPdf);
} finally {
  profile.close();
}

const reloaded = await UserProfile.load('/finance-user', {
  native: abe.native,
});
reloaded.close();
```

The local demo certificate above is not a production identity system. In
production, enroll the profile's CSR/public key through the actual CA or
application trust process.

## Private signing formats

**6.2.1-beta source builds** create `signing.key` as unencrypted DER PKCS#8.
The public 6.2.0 SDK retains the SDK-specific `HCPASK01` format:
8-byte magic/version, one-byte algorithm selector, raw public key,
expanded liboqs ML-DSA secret key, and the traditional secret component where
applicable (32-byte Ed25519 seed, 57-byte Ed448 seed, or 48-byte big-endian
P-384 scalar). Component sizes are determined by the selector; exact total
length is required. There is no native struct/pointer serialization.

`profile.meta` is `HCPUPR01` followed by the one-byte selector. The selector must
match `signing.key`; `signing-public.key` must match the stored public key. The
format provides no independent identity binding or authenticated association
between the ABE key and signing key. Filesystem access controls protect that
association. In 6.2.1-beta, standalone handles default to PKCS#8 and can also
exchange password-protected PKCS#8 and PKCS#12 identities. Legacy `HCPASK01`
profiles remain readable. Seedless legacy composites cannot be converted to the
standard private-key representation; they remain usable in their legacy profile.
See [key exchange and offline CRLs](offline-pki.md) for format and version limits.

## Server trust modes and recipient workflow

Both server trust modes are implemented and covered by the native/WASM signature
workflow tests.

Use these snippets with an owner-signed `encrypted` PDF ciphertext and trusted
certificates already established by the application. `abe_public_key` is the
public ABE key, `trusted_server_key` belongs only to the explicitly authorized
trusted server, and `recipient_key` belongs to the final recipient.

### Trusted server

A trusted server must hold an ABE user key that satisfies the ciphertext policy.
It decrypts the user's ciphertext, verifies the user's embedded PDF signature,
adds the server/agency PDF signature as a later PDF revision, and re-encrypts the
updated document under the requested ABE public key and policy.

Python:

```python
countersigned = abe.countersign_document(
    abe_public_key,
    trusted_server_key,
    encrypted,
    "finance and admin",
    signer=server_signer,
    user_certificate=owner_cert,
    server_certificate=server_cert,
)

final_pdf = abe.decrypt_and_verify_document(
    recipient_key,
    countersigned,
    expected_certificate=server_cert,
    index=1,
)

SignatureKey.verify_document(
    final_pdf,
    owner_cert,
    index=0,
    require_current_revision=False,
)
SignatureKey.verify_document(
    final_pdf,
    server_cert,
    index=1,
)
```

The native orchestration API is
`hybrid_cpabe_countersignBuffer_document_with_params`. The resulting PDF keeps
the original user signature and adds the server signature as a separate revision;
the server does not overwrite the user's signature.

### Untrusted server

An untrusted server never receives an ABE decryption key or plaintext. It signs
the opaque ciphertext using `hybrid_cpabe_signBuffer_ciphertext`, producing the
versioned `HCPACT01` envelope. Recipients first verify that outer server signature
with `hybrid_cpabe_verifyBuffer_ciphertext`, recover the original ciphertext, and
only then perform ABE decryption and verify the user's embedded PDF signature.

Python:

```python
metadata = b"request-id:example-001"

envelope = server_signer.sign_ciphertext(
    encrypted,
    metadata=metadata,
)

recovered_ciphertext = SignatureKey.verify_ciphertext(
    envelope,
    server_signer.public_key,
    server_signer.algorithm,
    expected_metadata=metadata,
)

recovered_pdf = abe.decrypt_and_verify_document(
    recipient_key,
    recovered_ciphertext,
    expected_certificate=owner_cert,
    index=0,
)
```

The recipient verifies the server envelope first. Only after that succeeds does
it pass the recovered ciphertext to ABE decryption and inner PDF verification.

Signing ciphertext authenticates the ciphertext envelope and its bound metadata;
it does not claim that the server saw or approved the plaintext PDF.

### Recipient with matching ABE policy

A second user whose ABE key satisfies the policy can decrypt the resulting
ciphertext and recover the signed PDF. For a trusted-server countersign flow, the
recipient can verify both PDF revisions independently: the original user's
signature and the later server signature. For an untrusted-server flow, the
recipient verifies the outer ciphertext signature first, then decrypts and
verifies the inner user PDF signature.

### JavaScript / TypeScript

The same two trust modes use the same object boundaries:

```js
const countersigned = abe.countersignDocument({
  publicKey: abePublicKey,
  secretKey: trustedServerKey,
  ciphertext: encrypted,
  policy: 'finance and admin',
  signer: serverSigner,
  userCertificate: ownerCertificate,
  serverCertificate,
});

const finalPdf = abe.decryptAndVerifyDocument({
  secretKey: recipientKey,
  ciphertext: countersigned,
  expectedCertificate: serverCertificate,
  index: 1,
});

serverSigner.verifyDocument({
  document: finalPdf,
  expectedCertificate: ownerCertificate,
  index: 0,
  requireCurrentRevision: false,
});

const metadata = new TextEncoder().encode('request-id:example-001');
const envelope = serverSigner.signCiphertext(encrypted, { metadata });

const recoveredCiphertext = serverSigner.verifyCiphertext({
  envelope,
  serverPublicKey: serverSigner.publicKey,
  algorithm: serverSigner.algorithm,
  expectedMetadata: metadata,
});

abe.decryptAndVerifyDocument({
  secretKey: recipientKey,
  ciphertext: recoveredCiphertext,
  expectedCertificate: ownerCertificate,
  index: 0,
});
```

The user-profile ABE/document APIs and the server trust-mode workflows are also
exposed through the current Python/WASM surfaces. `user_profile_decrypt_and_verify`
remains the legacy signed-payload helper; the document and ciphertext-envelope
workflows above use the dedicated document/signature APIs instead.
