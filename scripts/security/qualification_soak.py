"""Real elapsed-time endurance, with independent periodic client and database trials."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

from location_admission import environment
from replica_revocation import request, server


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def exercise(args):
    if not __debug__:
        raise RuntimeError("assertions are required")
    out = args.output.resolve()
    out.mkdir(exist_ok=False)
    duration = 75 if args.pilot else 72 * 3600
    trials = 1 if args.pilot else 100
    repo = Path(__file__).resolve().parents[2]
    token = args.token.resolve()
    api, cli = args.api.resolve(), args.cli.resolve()
    files = [api, cli, token/"client", token/"libcitadel-pkcs11.so", repo/"pkcs11/rehearse.py",
             Path(__file__).resolve(), *[repo/"scripts/security"/name for name in
             ("pg_ha_controller.py","pg_ha_rehearsal.py","postgres_replication_services.py",
              "location_admission.py","replica_revocation.py")]]
    def hashes():
        return {str(path):digest(path) for path in files}
    expected = hashes()
    plan = dict(seconds=duration, trials=trials, hashes=expected, mode="pilot" if args.pilot else "72h",
                limits="one host; persistent API, separate periodic token and PostgreSQL processes",
                cadence_seconds=2, max_gap_seconds=15, max_read_seconds=5, max_promotion_seconds=30)
    (out/"plan.json").write_text(json.dumps(plan, indent=2))
    def trial(index):
        if hashes() != expected:
            raise RuntimeError("artifact changed")
        target = out / f"trial-{index:03d}"
        target.mkdir()
        for name in ("client","libcitadel-pkcs11.so"):
            (target/name).symlink_to(token/name)
        with (target/"trial.log").open("x") as log:
            subprocess.run([sys.executable, repo/"pkcs11/rehearse.py", api, cli], cwd=target,
                           stdout=log, stderr=subprocess.STDOUT, check=True, timeout=120)
            subprocess.run([sys.executable, repo/"scripts/security/pg_ha_rehearsal.py", target/"pg"],
                           stdout=log, stderr=subprocess.STDOUT, check=True, timeout=240)
        assert json.loads((target/"receipt.json").read_text())["result"] == "PASS"
        pg = json.loads((target/"pg/receipt.json").read_text())
        assert pg["result"] == "PASS" and pg["promotion"]["detection_and_promotion_seconds"] < 30
        assert all(pg["cleanup"]["removed_containers"].values()) and pg["cleanup"]["removed_network"]
        return index

    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(1) as executor:
        root = Path(tmp)
        admin = secrets.token_hex(32)
        env = environment(root, secrets.token_hex(32), admin)
        data = root / "data"
        subprocess.run([cli, "backup", "init-revocations"], env=dict(env, CITADEL_DATA_DIR=str(data)),
                       capture_output=True, check=True)
        with server(api, data, env) as port:
            def post(path, body, expected_status=200):
                code, value = request(port,"POST",path,admin,body)
                assert code == expected_status, (path,code)
                return value
            parent = None
            for kind in ("Root","Domain","KeyEncrypting","DataEncrypting"):
                body = dict(key_type=kind,name="soak")
                if parent:
                    body["parent_id"] = parent
                parent = post("/api/keys",body,201)["key_id"]
                post(f"/api/keys/{parent}/activate",{})
                if kind == "Domain":
                    tenant = parent
            retired = post("/api/auth/keys",dict(name="retired",scopes=["record-read"],allowed_domains=[tenant]),201)
            message = secrets.token_hex(64)
            blob = post(f"/api/v1/keys/{parent}/records/soak/encrypt",dict(plaintext=message,aad="a",context="c"))
            read = dict(blob=blob,aad="a",context="c")
            path = "/api/v1/records/soak/decrypt"
            assert request(port,"POST",path,retired["api_key"],read)[1]["plaintext"] == message
            assert request(port,"DELETE","/api/auth/keys/"+retired["key_id"],admin)[0] == 200
            start = previous = time.monotonic()
            status = dict(state="RUNNING", started_epoch=time.time(), exact=0, denied=0, trials=0,
                          maximum_gap=0, maximum_read=0)
            pending = None
            def save():
                tmpfile = out/"next.json"
                tmpfile.write_text(json.dumps(status,indent=2))
                os.replace(tmpfile,out/"state.json")
            try:
                with (out/"progress.jsonl").open("x") as log:
                    while True:
                        now = time.monotonic()
                        elapsed = now-start
                        status.update(elapsed=elapsed, maximum_gap=max(status["maximum_gap"],now-previous))
                        previous = now
                        assert status["maximum_gap"] < 15
                        assert post(path,read)["plaintext"] == message
                        status["exact"] += 1
                        status["maximum_read"] = max(status["maximum_read"], time.monotonic()-now)
                        assert status["maximum_read"] < 5
                        code, value = request(port,"POST",path,retired["api_key"],read)
                        assert code == 401 and (value is None or "plaintext" not in value)
                        status["denied"] += 1
                        if pending and pending.done():
                            status["trials"] = pending.result()
                            pending = None
                        if not pending and status["trials"] < trials and elapsed >= duration*status["trials"]/trials:
                            pending = executor.submit(trial,status["trials"]+1)
                        if status["exact"] % 30 == 1:
                            print(json.dumps(status),file=log,flush=True)
                            save()
                        if elapsed >= duration and not pending:
                            break
                        time.sleep(max(0,now+2-time.monotonic()))
                assert status["trials"] == trials and status["exact"] >= duration*.49
                assert hashes() == expected
                status["state"] = "PILOT_PASS" if args.pilot else "PASS"
            except BaseException:
                status["state"] = "FAILED"
                raise
            finally:
                save()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("api","cli","token","output"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--pilot",action="store_true")
    exercise(parser.parse_args())
