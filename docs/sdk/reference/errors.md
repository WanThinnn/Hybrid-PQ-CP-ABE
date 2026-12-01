---
title: Errors and return codes
icon: lucide/triangle-alert
---

# Errors and return codes

Native status values are declared in `api.h`. Success is zero; failures are
negative. `getErrorMessage(code)` returns library-owned text; do not free it.

| Code | C constant | Meaning |
| --- | --- | --- |
| 0 | `HCPABE_SUCCESS` | Operation succeeded |
| -1 | `HCPABE_ERR_FILE_NOT_FOUND` | File/path/I/O failure, including document output creation |
| -2 | `HCPABE_ERR_INVALID_KEY` | Invalid or mismatched key material |
| -3 | `HCPABE_ERR_POLICY_MISMATCH` | Attributes do not satisfy policy |
| -4 | `HCPABE_ERR_CRYPTO_FAILED` | Cryptographic or encoding operation failed |
| -5 | `HCPABE_ERR_INVALID_PARAM` | Invalid argument, selector, size or state |
| -6 | `HCPABE_ERR_MEMORY` | Allocation failure |
| -7 | `HCPABE_ERR_UNSUPPORTED_FORMAT` | Unsupported format/adapter |
| -8 | `HCPABE_ERR_VERSION_MISMATCH` | Unsupported ciphertext version |
| -9 | `HCPABE_ERR_SIGNATURE_INVALID` | Signature verification failed |

Malformed documents may fail at different validation layers; do not require
every tamper case to return -9. Treat any nonzero result as failure and do not
use output data. Byte outputs must start NULL/0, be distinct and not alias
inputs. Free successful byte outputs using `freeBuffer` from the same library.

## Python and JavaScript

Modern bindings raise `AbeError` with `code` and `operation`. Policy and signature
failures specialize to `PolicyMismatchError` and `SignatureInvalidError`.
Python input validation may raise `ValueError`/`TypeError`; JavaScript may raise
`RangeError`/`TypeError`. Signature helpers returning `bool`/`boolean` return
false for an invalid signature; malformed arguments can still raise.

```python
from pq_cp_abe import PqCpAbe, Scheme, AbeError

abe = PqCpAbe(scheme=Scheme.AC17)

try:
    plaintext = abe.decrypt(user_key, ciphertext)  # application-provided buffers
except AbeError as error:
    print(error.code, error.operation)
    raise
```

Do not silently retry with weaker schemes, omit verification, or switch the
trusted certificate on failure. Raw FFI exports have their own internal status
domains and are not substitutes for this public C ABI.

## CLI and deployment errors

CLI processes return a nonzero exit status on failure, not necessarily the
negative C code itself. Check exit status before consuming output files.
Document file APIs refuse overwrite and avoid output creation before successful
verification. They do not promise a crash-atomic business transaction.

Replay admission failures and database outages belong to the deployment layer.
The [SQLite reference](../../post-quantum-digital-signature/replay-protection.md)
rejects repeats and storage failures; successful signature verification alone
does not establish freshness.
