"""Guest-side lifecycle controls for the sustained invoice rehearsal."""
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

import distributed_credential_guest as dg


def disk_usage(paths):
    return {path: dict(zip(("total", "used", "free"), shutil.disk_usage(path))) for path in paths}


def fixture():
    return json.loads((dg.LOCAL / "fixture/state.json").read_text())


def rotate():
    path = "/api/keys/" + fixture()["key_id"]
    status, before = dg.call("GET", path)
    assert status == 200, status
    status, result = dg.call("POST", path + "/rotate", body={})
    assert status == 200, (status, result)
    status, after = dg.call("GET", path)
    assert status == 200, status
    assert after["version"] == before["version"] + 1, (before, after)
    return dict(status=200, version_before=before["version"], version_after=after["version"])


def backup():
    path = dg.LOCAL / "load-backup.bin"
    result = subprocess.run([dg.CLI, "backup", "create", str(path)], env=dg.environment(), capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert path.stat().st_size > 0
    return dict(returncode=result.returncode, bytes=path.stat().st_size)


def sentinel():
    current = fixture()
    expected = "post-rotation invoice " + str(time.monotonic_ns())
    status, blob = dg.call("POST", "/api/v1/keys/" + current["key_id"] + "/records/invoice/encrypt",
                           body=dict(plaintext=expected, aad="billing", context="a5"))
    assert status == 200, status
    assert blob["key_version"] == current["records"][0]["key_version"] + 1, blob["key_version"]
    dg.private_json(dg.LOCAL / "a6/rotated.json", dict(blob=blob, plaintext=expected))
    status, result = dg.call("POST", "/api/v1/records/invoice/decrypt", "reader",
                             dict(blob=blob, aad="billing", context="a5"))
    assert status == 200 and result == dict(plaintext=expected), "rotated ciphertext mismatch"
    return dict(status=status, exact=True, key_version=blob["key_version"])


def restore():
    dg.stop()
    target = dg.LOCAL / "restored-data"
    environment = dg.environment()
    environment["CITADEL_DATA_DIR"] = str(target)
    result = subprocess.run([dg.CLI, "backup", "restore", str(dg.LOCAL / "load-backup.bin")],
                            env=environment, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    (dg.LOCAL / "data").rename(dg.LOCAL / "original-data")
    target.rename(dg.LOCAL / "data")
    dg.start()
    current = fixture()
    rotated = json.loads((dg.LOCAL / "a6/rotated.json").read_text())
    checks = []
    for blob, expected in ((current["records"][0], current["plaintext"][0]),
                           (rotated["blob"], rotated["plaintext"])):
        status, plaintext = dg.call("POST", "/api/v1/records/invoice/decrypt", "reader",
                                    dict(blob=blob, aad="billing", context="a5"))
        assert status == 200 and plaintext == dict(plaintext=expected), "restored invoice mismatch"
        checks.append(dict(status=status, exact=True))
    for alias in ("warmed", "load-revoke"):
        status, result = dg.call("POST", "/api/v1/records/invoice/decrypt", alias,
                                 dict(blob=current["records"][1], aad="billing", context="a5"))
        assert status == 401 and (not isinstance(result, dict) or "plaintext" not in result)
        checks.append(dict(status=status, exact=False))
    return dict(restore_returncode=0, checks=checks)


def launch(command):
    payload = base64.b64encode(json.dumps(dict(action="load", seconds=command["seconds"], paced=command.get("paced", False),
        concurrency=command["concurrency"], seed=command["seed"], label=command["label"])).encode()).decode()
    log = (dg.LOCAL / "a6-worker.log").open("wb")
    process = subprocess.Popen(["python3", "/workload.py", payload], stdout=log, stderr=log, start_new_session=True)
    (dg.LOCAL / "a6-worker.pid").write_text(str(process.pid))
    return dict(pid=process.pid)


def status(command):
    summary = dg.LOCAL / "a6" / (command["label"] + ".summary.json")
    if summary.exists():
        return dict(completed=True, summary=json.loads(summary.read_text()))
    pid = int((dg.LOCAL / "a6-worker.pid").read_text())
    process = Path(f"/proc/{pid}/stat")
    if not process.exists() or process.read_text().split()[2] == "Z":
        log = (dg.LOCAL / "a6-worker.log").read_text()
        return dict(completed=False, failed=True, diagnostic=log[-4000:])
    return dict(completed=False, failed=False)


def execute(command):
    action = command["action"]
    if action in ("rotate", "backup", "sentinel", "restore"):
        return {"rotate": rotate, "backup": backup, "sentinel": sentinel, "restore": restore}[action]()
    if action == "disk":
        return disk_usage(command["paths"])
    if action == "copy-fixture":
        shutil.copytree(dg.SHARED / "fixture", dg.LOCAL / "fixture", dirs_exist_ok=True)
        return dict(copied=True)
    if action == "launch":
        return launch(command)
    if action == "status":
        return status(command)
    if action == "scenario":
        return dg.execute(command["command"])
    raise ValueError("unknown workload control")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without optimization")
    os.umask(0o077)
    command = json.loads(base64.b64decode(sys.argv[1], validate=True))
    started = time.monotonic_ns()
    try:
        result = execute(command)
        result.update(guest_start_ns=started, guest_end_ns=time.monotonic_ns())
        print("A6_CONTROL " + json.dumps(result), flush=True)
    except Exception as error:
        path = dg.LOCAL / "a6-control-error.json"
        path.write_text(json.dumps(dict(action=command["action"], error=type(error).__name__, message=str(error),
            guest_start_ns=started, guest_end_ns=time.monotonic_ns()), indent=2))
        raise
