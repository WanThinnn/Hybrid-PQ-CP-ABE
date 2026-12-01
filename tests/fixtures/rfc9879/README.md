# RFC 9879 test vectors

The six base64 files are the exact PKCS#12 vectors from Appendix A of
[RFC 9879](https://www.rfc-editor.org/rfc/rfc9879.html), extracted from the RFC
Editor's plain-text publication. The password is `1234`.
`manifest.json` records SHA-256 hashes of their decoded DER bytes.

The implemented PBMAC1 profile accepts A.1 (SHA256 HMAC and PRF). A.2/A.3 use
SHA512 algorithms outside the selected profile and must fail closed. A.4/A.5/A.6
must be rejected for their invalid parameters or MACs. MAC-only vector tests
are independent of the SDK's supported private-key and X.509 algorithm set.
