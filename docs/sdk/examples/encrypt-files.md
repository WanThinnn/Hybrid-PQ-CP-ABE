---
title: Encrypt files
icon: lucide/files
---

# Encrypt a finance report

This complete Python example creates a new AC17 authority, grants a finance
administrator a key, and encrypts a report requiring both attributes. Run it in
a fresh directory with the matching SDK installed.

```python
from pathlib import Path
from pq_cp_abe import (Scheme, setup_files, generate_secret_key_file,
                      encrypt_file, decrypt_file)

Path("report.txt").write_text("Finance report: approved budget", encoding="utf-8")
setup_files("finance", scheme=Scheme.AC17)
generate_secret_key_file("finance_msk.key", "finance admin", "admin.key", scheme=Scheme.AC17)
encrypt_file("finance_pk.key", "report.txt", "finance and admin", "report.ct",
             scheme=Scheme.AC17, aes_key_bits=256)
decrypt_file("admin.key", "report.ct", "recovered.txt")
assert Path("recovered.txt").read_bytes() == Path("report.txt").read_bytes()
```

Keep `finance_msk.key` with the authority; send `admin.key` only to its intended
recipient. A user with only `finance` cannot satisfy `finance and admin`.
This example encrypts data without an author's digital signature.

For full Node and CoverCrypt file tutorials see
[Python file encryption](../../bindings/python/encrypt-files.md) and
[JavaScript file encryption](../../bindings/wasm/encrypt-files.md).
