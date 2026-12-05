---
title: Replay protection
icon: lucide/shield-check
---

# Ciphertext envelope replay protection

`hybrid_cpabe_verifyBuffer_ciphertext` verifies authenticity and exact expected
metadata. Repeating the same valid envelope still verifies. Replay admission is
a separate, persistent application decision; it does not require another key.

## Authenticated request metadata

The reference implementation is
[examples/python/ciphertext_replay_guard.py](../../examples/python/ciphertext_replay_guard.py). It uses existing SDK functions and
SQLite from the Python standard library. The sender generates a fresh random
128-bit request ID (for example, `secrets.token_hex(16)`) and signs canonical JSON:

```json
{"audience":"filing","expires_at":1100,"issued_at":1000,"request_id":"abababababababababababababababab","tenant":"department-a","version":1}
```

The example timestamps are test values. Production uses Unix seconds. Both sides
call `request_metadata(...)` to obtain identical bytes. The receiver pins the
server public key and algorithm from trusted configuration, and takes the
expected tenant/audience from its authorized route/session. Never select trust
or authorization solely from unverified envelope fields.

The default maximum lifetime is 300 seconds, with 30 seconds of clock skew.
Requests issued too far in the future, already expired, or with an excessive
lifetime are rejected. Check the signature against the exact metadata before
reserving the request ID. A failed signature must not consume a legitimate ID.

## Atomic admission

After verification, one database transaction performs:

1. Remove records whose expiry plus allowed skew has strictly passed.
2. Insert `(tenant, audience, request_id, retain_until)` under a unique constraint.
3. Commit before returning ciphertext to the application.

A duplicate or storage/commit failure rejects the request. Concurrent workers
share the same database; a process-local set is insufficient. The uniqueness
namespace deliberately excludes signing-key ID so rotation cannot reset replay
state. Authentication still pins the appropriate current/accepted key.

This provides **at-most-once admission**, not exactly-once processing. A crash
after commit may consume a request without completing its business operation.
For retries, atomically store the verified request in the application's inbox
with a processing/result status, and apply business effects transactionally or
through an outbox. Return the recorded result to authorized retries; do not
blindly execute the request again.

## Deployment requirements

- Use a protected persistent local SQLite file for a single host. All service
  workers must use that same file. Avoid network-mounted SQLite files.
- Multiple hosts/regions need a shared database with transactional uniqueness,
  using the same tenant/audience/ID namespace. Fail closed on database failure.
- Use a trusted server clock. Do not roll the clock or replay database back to
  an earlier state: expired-record cleanup assumes time advances. After a
  restore/clock incident, reject pre-recovery requests or restore the complete
  admission log before accepting traffic.
- Back up and protect the database as authorization state. Reinitializing it
  while old requests remain valid permits replay.
- Browser/WASM clients cannot enforce server-wide replay protection with local
  storage. A native C/C++, Python or Node/npm server follows the same sequence:
  verify envelope, atomically admit metadata, then process ciphertext. No ABE
  decryption key is required on an untrusted server.
- This authenticates package submission, not the enclosed PDF's signer or a
  user's authorization. Verify the inner document after authorized decryption.

## Acceptance checks

`tests/test_signature_replay.py` uses actual ML-DSA signatures and checks bad
metadata, invalid signatures, expiry, future issue time, excessive lifetime,
eight concurrent submissions, reopening the database and key rotation.
The native and WASM negative suites separately check envelope tampering.

After building the SDK, run `make test-signature-hardening` from the repository
root for the native compatibility, PDF/CMS and replay suite. It uses prebuilt
artifacts without activating a compiler, rebuilding or changing the version
selection. Run Rust FFI tests with the configured Rust
toolchain and `cargo test --locked --manifest-path
bindings/ffi/pqc-underskrift/Cargo.toml --test ffi_api` for structural overflow
and prepare/finalize ownership checks.
