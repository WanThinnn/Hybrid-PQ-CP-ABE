from pathlib import Path
import time
from pq_cp_abe import PqCpAbe, Scheme, SignatureKey, SignatureAlgorithm, DocumentFormat

abe = PqCpAbe(scheme=Scheme.AC17)
authority = abe.setup()
now = int(time.time())
with abe.keygen_with_signing(authority.master_secret_key, "finance admin",
                             algorithm=SignatureAlgorithm.ML_DSA_87) as user:
    certificate = user.signer.issue_certificate("CN=Finance approver",
                                               not_before=now-60, not_after=now+3600)
    encrypted = abe.encrypt_and_sign_document(authority.public_key,
        Path("input.pdf").read_bytes(), "finance and admin", signer=user.signer,
        certificate=certificate, format=DocumentFormat.PDF)
    Path("report.ct").write_bytes(encrypted)
    signed_pdf = abe.decrypt_and_verify_document(user.secret_key, encrypted,
                                                 expected_certificate=certificate)
    assert SignatureKey.verify_document(signed_pdf, certificate) == SignatureAlgorithm.ML_DSA_87
    Path("signed-report.pdf").write_bytes(signed_pdf)