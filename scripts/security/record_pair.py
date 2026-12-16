"""Paired same-host regression screen for the repeatable native record route."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import hashlib
import json
import secrets
import statistics
import sys
import tempfile
import time

from location_admission import environment
from replica_revocation import request, server


def sample(api, concurrency):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        admin = secrets.token_hex(32)
        env = environment(root, secrets.token_hex(32), admin)
        for var in ["CITADEL_CHECKPOINT_DIR", "CITADEL_REVOCATION_DIR"]:
            del env[var]
        with server(api, root/"data", env) as port:
            def post(path, body, expected=200):
                code, value = request(port, "POST", path, admin, body)
                assert code == expected, (code,path)
                return value
            parent = None
            for kind in ("Root","Domain","KeyEncrypting","DataEncrypting"):
                body = dict(name="trial", key_type=kind)
                if parent:
                    body["parent_id"] = parent
                parent = post("/api/keys",body,201)["key_id"]
                post(f"/api/keys/{parent}/activate",{})
                if kind == "Domain":
                    domain = parent
            readers = [post("/api/auth/keys",dict(name=f"test-{i}", scopes=["record-read"],
                            allowed_domains=[domain]),201)["api_key"] for i in range(16)]
            message = secrets.token_hex(512)
            blob = post(f"/api/v1/keys/{parent}/records/invoice/encrypt",
                        dict(plaintext=message,aad="a",context="c"))
            def read(index):
                start = time.monotonic()
                status, value = request(port,"POST","/api/v1/records/invoice/decrypt",readers[index%16],
                                        dict(blob=blob,aad="a",context="c"))
                assert status == 200 and value["plaintext"] == message
                return 1000*(time.monotonic()-start)
            with ThreadPoolExecutor(concurrency) as workers:
                list(workers.map(read,range(64)))
                start = time.monotonic()
                raw = list(workers.map(read,range(512)))
                seconds = time.monotonic()-start
            return dict(p95=sorted(raw)[486], rate=len(raw)/seconds, raw=raw)


def run(master, candidate, output):
    if not __debug__:
        raise RuntimeError("assertions required")
    output.mkdir(exist_ok=False)
    hashes = [hashlib.sha256(p.read_bytes()).hexdigest() for p in (master,candidate)]
    assert hashes[0] != hashes[1]
    (output/"plan.json").write_text(json.dumps(dict(sha256=hashes, pairs=4, concurrency=[8,32],
        criterion="median paired p95 ratio <= 1.15 and rate ratio >= .90; same-binary control first")))
    results = []
    with (output/"raw.jsonl").open("x") as log:
        for control in [True,False]:
            for c in (8,32):
                pairs = []
                for i in range(4):
                    samples = {}
                    for which in ((0,1) if i%2 == 0 else (1,0)):
                        index = 0 if control else which
                        value = sample([master,candidate][index], c)
                        print(json.dumps(dict(control=control, concurrency=c, pair=i, side=which,
                                              sha256=hashes[index], **value)), file=log, flush=True)
                        samples[which] = value
                    pairs.append([samples[1][k]/samples[0][k] for k in ("p95","rate")])
                latency, rate = [statistics.median(v) for v in zip(*pairs)]
                result = dict(control=control,concurrency=c,ratios=pairs,p95_ratio=latency,rate_ratio=rate,
                              passed=latency<=1.15 and rate>=.90 and
                              (not control or (latency>=1/1.15 and rate<=1/.90)))
                results.append(result)
                print(json.dumps(result),flush=True)
                (output/"results.json").write_text(json.dumps(results,indent=2))
    if not all(r["passed"] for r in results):
        raise SystemExit("no regression clearance; inspect controls and results")


if __name__ == "__main__":
    run(*(Path(p).resolve() for p in sys.argv[1:]))
