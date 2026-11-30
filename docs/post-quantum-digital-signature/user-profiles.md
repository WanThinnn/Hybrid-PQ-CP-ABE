# User profiles (development)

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

The API takes the buffer from `generate_secret_key`/`genkeyBuffer`, writes its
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
from pq_cp_abe import UserProfile, SignatureAlgorithm

# abe_user_key is the buffer already issued by generate_secret_key(...).
with UserProfile.create("alice-profile", abe_user_key,
                        SignatureAlgorithm.ML_DSA_65_ED25519) as user:
    signature = user.sign(b"document bytes", context=b"application context")
    public_key = user.public_key

# Later: load both user credentials once.
with UserProfile("alice-profile") as user:
    plaintext = user.decrypt(ciphertext)
    # For the existing server-signed ABE payload workflow:
    plaintext = user.decrypt_and_verify(signed_ciphertext, server_public_key)
```

`sign` returns a detached signature. It does not yet build CMS or embed a PDF
signature. A signing certificate matching this public key must be obtained
separately. The Python wrapper serializes its own calls and `close`; native C
callers are responsible for the lifetime contract.

## Private signing format v1

`signing.key` uses the SDK-specific `HCPASK01` format, not RFC seed serialization
or PKCS#8: 8-byte magic/version, one-byte algorithm selector, raw public key,
expanded liboqs ML-DSA secret key, and the traditional secret component where
applicable (32-byte Ed25519 seed, 57-byte Ed448 seed, or 48-byte big-endian
P-384 scalar). Component sizes are determined by the selector; exact total
length is required. There is no native struct/pointer serialization.

`profile.meta` is `HCPUPR01` followed by the one-byte selector. The selector must
match `signing.key`; `signing-public.key` must match the stored public key. The
format provides no independent identity binding or authenticated association
between the ABE key and signing key. Filesystem access controls protect that
association. Public direct import/export of standalone signature handles and
standard seed/PKCS#8 interchange remain separate future work.

## Server trust modes and integration still pending

- Trusted server: with explicit ABE access, decrypt, verify the user's PDF
  signature, then append the agency PDF signature as a permitted incremental
  update and optionally re-encrypt. Validate existing signatures/revisions.
- Untrusted server: receive and sign ciphertext only; never receive the user's
  private keys or plaintext. The recipient verifies the outer server signature
  before decrypting, then verifies the inner user's PDF signature.

Signing ciphertext attests to the envelope, not to the PDF content or the user's
inner signature. These two workflows require distinct APIs and outcomes. The
current `user_profile_decrypt_and_verify` delegates to the existing
decrypt-then-verify payload API; it is not the future outer ciphertext-signature
protocol. Native PDF orchestration, certificates/PKIX, incremental second
signatures, old-file migration and a versioned signed-ciphertext envelope remain
in the implementation plan. JS/WASM high-level profile support has not been
implemented or accepted yet.
