# SPDX-License-Identifier: Apache-2.0
"""Local measurements, malformed inputs, and public native/WASM interchange data."""
import base64
import json
from pathlib import Path
import random
import statistics
import time

from pq_cp_abe import SignatureKey, SignatureAlgorithm, verify_document, AbeError, get_version

ROOT=Path(__file__).resolve().parents[1]
pdf=(ROOT/'vendor/pqc-underskrift/tests/fixtures/sample.pdf').read_bytes()
now=int(time.time())
records,measurements=[],[]
for algorithm in SignatureAlgorithm:
    with SignatureKey.generate(algorithm) as key:
        cert=key.issue_certificate('CN=SDK Interop Test',not_before=now-60,not_after=now+86400)
        durations=[]
        for _ in range(3):
            start=time.perf_counter();signed=key.sign_document(pdf,cert);durations.append((time.perf_counter()-start)*1000)
        start=time.perf_counter()
        for _ in range(3):assert verify_document(signed,cert)==algorithm
        measurements.append({'algorithm':int(algorithm),'input_bytes':len(pdf),'signed_bytes':len(signed),
                             'sign_mean_ms':statistics.mean(durations),'verify_mean_ms':(time.perf_counter()-start)*1000/3})
        records.append({'algorithm':int(algorithm),'certificate':base64.b64encode(cert).decode(),
                        'pdf':base64.b64encode(signed).decode()})
        # Mutate covered original bytes, rather than accepting changes to padding.
        for offset in random.Random(algorithm).sample(range(len(pdf)),min(24,len(pdf))):
            changed=bytearray(signed);changed[offset]^=1
            try:verify_document(bytes(changed),cert)
            except AbeError:pass
            else:raise AssertionError(f'modified PDF accepted: {algorithm}/{offset}')
        for size in [0,1,2,3,7,32,len(cert)//2]:
            try:verify_document(signed,cert[:size])
            except AbeError:pass
            else:raise AssertionError('truncated certificate accepted')
out=ROOT/'build/tmp';out.mkdir(parents=True,exist_ok=True)
version=get_version()
(out/'pdf-signature-native.json').write_text(json.dumps({
    'version':version,'producer':'native','records':records,
}),encoding='utf-8')
(out/'signature-benchmark-native.json').write_text(json.dumps(measurements,indent=2),encoding='utf-8')
other=out/'pdf-signature-wasm.json'
if other.exists():
    fixture=json.loads(other.read_text())
    if fixture.get('version')==version and fixture.get('producer')=='wasm':
        for record in fixture.get('records',[]):
            assert int(verify_document(base64.b64decode(record['pdf']),base64.b64decode(record['certificate'])))==record['algorithm']
    else:
        print(f'SKIP stale WASM interchange fixture: {other}')
print('PASS native measurements (3 iterations/algorithm), covered-byte mutations, truncated certificates and available WASM interchange')
