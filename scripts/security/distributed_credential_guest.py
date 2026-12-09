"""Private guest control commands for the distributed credential rehearsal."""
import base64
from contextlib import nullcontext
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error

from replica_revocation import request

LOCAL = Path(os.environ.get("CITADEL_A5_LOCAL", "/local"))
SHARED = Path(os.environ.get("CITADEL_A5_SHARED", "/shared"))
API = os.environ.get("CITADEL_A5_API", "/bin/citadel-api")
CLI = os.environ.get("CITADEL_A5_CLI", "/bin/citadel")
PORT = int(os.environ.get("CITADEL_A5_PORT", "8080"))


def path_is_missing(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def private_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as output:
        os.chmod(path, 0o600)
        json.dump(value, output)
        output.flush()
        os.fsync(output.fileno())


def environment(external=True):
    master = (LOCAL / "root.key").read_bytes()
    bootstrap = (SHARED / "fixture/bootstrap").read_text()
    env = {key: value for key, value in os.environ.items() if not key.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, bootstrap.encode(), hashlib.sha256).hexdigest(),
               CITADEL_REPLAY_STORE="file", CITADEL_DATA_DIR=str(LOCAL / "data"),
               CITADEL_REVOCATION_DIR=str(SHARED / "journal"),
               CITADEL_CHECKPOINT_DIR=str(SHARED / "checkpoint"),
               CITADEL_PORT=str(PORT), CITADEL_RATE_LIMIT_RPS="1000",
               CITADEL_RATE_LIMIT_BURST="10000")
    if external:
        env["CITADEL_API_KEYS_PATH"] = str(SHARED / "credentials/api-keys.json")
    return env


def token(alias):
    if not alias or "/" in alias or alias.startswith("."):
        raise ValueError("invalid credential alias")
    local = LOCAL / "fixture" / alias
    return (local if local.exists() else SHARED / "fixture" / alias).read_text()


def call(method, path, alias="admin", body=None):
    try:
        return request(PORT, method, path, token(alias), body)
    except (TimeoutError, socket.timeout) as error:
        return 0, {"transport_error": type(error).__name__}
    except urllib.error.URLError as error:
        return 0, {"transport_error": type(error.reason).__name__}


def start(external=True):
    LOCAL.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not (LOCAL / "root.key").exists():
        shutil.copy2(SHARED / "fixture/root.key", LOCAL / "root.key")
    if not (LOCAL / "data").exists():
        shutil.copytree(SHARED / "template", LOCAL / "data")
    if external:
        shutil.copytree(SHARED / "fixture", LOCAL / "fixture", dirs_exist_ok=True)
    pidfile = LOCAL / "api.pid"
    if pidfile.exists():
        try:
            os.kill(int(pidfile.read_text()), 0)
        except ProcessLookupError:
            pidfile.unlink()
        else:
            raise ValueError("API process is already running")
    log = (LOCAL / "api.log").open("ab")
    process = subprocess.Popen([API], env=environment(external), stdin=subprocess.DEVNULL,
                               stdout=log, stderr=log, start_new_session=True)
    log.close()
    pidfile.write_text(str(process.pid))
    for _ in range(200):
        if process.poll() is not None:
            raise ValueError("API exited during startup: " + (LOCAL / "api.log").read_text()[-2000:])
        try:
            status, _ = request(PORT, "GET", "/health", "")
            if status == 200:
                return {"pid": process.pid, "ready": True}
        except OSError:
            pass
        time.sleep(0.1)
    raise ValueError("API readiness timed out")


def stop():
    pidfile = LOCAL / "api.pid"
    if not pidfile.exists():
        return {"stopped": True}
    pid = int(pidfile.read_text())
    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    for _ in range(100):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        status = Path(f"/proc/{pid}/stat")
        if status.exists() and status.read_text().split()[2] == "Z":
            break
        time.sleep(0.05)
    pidfile.unlink()
    return {"stopped": True}


def create(alias, scopes, domains=None):
    spec = {"name": alias, "scopes": scopes}
    if domains is not None:
        spec["allowed_domains"] = domains
    status, result = call("POST", "/api/auth/keys", body=spec)
    if status == 201:
        secret = result.pop("api_key")
        path = SHARED / "fixture" / alias
        with path.open("x") as output:
            os.chmod(path, 0o600)
            output.write(secret)
        private_json(SHARED / "fixture" / (alias + ".json"), result)
        result["token_sha256"] = hashlib.sha256(secret.encode()).hexdigest()
    return {"status": status, "body": result}


def prepare():
    if (SHARED / "fixture").exists():
        raise ValueError("use a fresh shared directory for each trial")
    LOCAL.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name in ("fixture", "credentials", "journal", "checkpoint"):
        (SHARED / name).mkdir(mode=0o700, exist_ok=True)
    private_json(SHARED / "fixture/state.json", {})
    (SHARED / "fixture/bootstrap").write_text(secrets.token_hex(32))
    root = secrets.token_bytes(32)
    (LOCAL / "root.key").write_bytes(root)
    (SHARED / "fixture/root.key").write_bytes(root)
    (LOCAL / "data").mkdir()
    subprocess.run([CLI, "backup", "init-revocations"], env=environment(False),
                   check=True, capture_output=True, timeout=60)
    start(False)
    try:
        status, admin = call("POST", "/api/auth/keys", "bootstrap",
                             {"name": "admin", "scopes": ["admin"]})
        assert status == 201, (status, admin)
        (SHARED / "fixture/admin").write_text(admin["api_key"])
        private_json(SHARED / "fixture/admin.json", {"key_id": admin["key_id"]})
        parent = None
        for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
            spec = {"key_type": kind, "name": kind}
            if parent:
                spec["parent_id"] = parent
            status, result = call("POST", "/api/keys", body=spec)
            assert status == 201, (kind, status, result)
            parent = result["key_id"]
            assert call("POST", f"/api/keys/{parent}/activate", body={})[0] == 200
            if kind == "Domain":
                domain = parent
                root_id = spec["parent_id"]
        status, other = call("POST", "/api/keys", body={"key_type": "Domain", "name": "other", "parent_id": root_id})
        assert status == 201
        assert call("POST", f"/api/keys/{other['key_id']}/activate", body={})[0] == 200
        for name in ("reader", "warmed", "journal-reader"):
            assert create(name, ["record-read"], [domain])["status"] == 201
        assert create("outsider", ["record-read"], [other["key_id"]])["status"] == 201
        assert create("revoked-admin", ["admin"])["status"] == 201
        expected = []
        records = []
        for index in range(32):
            invoice = f"customer invoice {index}\x00\u03bb" + secrets.token_hex(32)
            status, blob = call("POST", f"/api/v1/keys/{parent}/records/invoice/encrypt",
                                body={"plaintext": invoice, "aad": "billing", "context": "a5"})
            assert status == 200, (status, blob)
            expected.append(invoice)
            records.append(blob)
        private_json(SHARED / "fixture/state.json", {"domain": domain, "key_id": parent,
                     "plaintext": expected, "records": records})
    finally:
        stop()
    shutil.copy2(LOCAL / "data/api-keys.json", SHARED / "credentials/api-keys.json")
    shutil.copy2(SHARED / "credentials/api-keys.json", SHARED / "fixture/authority-before.json")
    shutil.copytree(LOCAL / "data", SHARED / "template")
    return {"prepared": True, "records": len(records), "distinct_messages": len(set(expected))}


def execute(command):
    action = command["action"]
    if action == "prepare":
        return prepare()
    if action == "start":
        return start()
    if action == "stop":
        return stop()
    if action == "read":
        fixture = json.loads((LOCAL / "fixture/state.json").read_text())
        body = dict(blob=fixture["records"][command["index"]], aad="billing", context="a5")
        missing = command.get("require_missing")
        path = SHARED / "credentials/api-keys.json"
        if missing:
            assert missing == "credentials"
            assert path_is_missing(path), "credential outage was not established before the request"
        status, result = call("POST", "/api/v1/records/invoice/decrypt", command["token"], body)
        if missing:
            assert path_is_missing(path), "credential path was recreated during the outage request"
        if status == 200:
            assert result == {"plaintext": fixture["plaintext"][command["index"]]}, "wrong invoice returned"
        else:
            assert not isinstance(result, dict) or "plaintext" not in result
        outcome = {"status": status, "exact": status == 200}
        if missing:
            outcome["credentials_absent_before_and_after"] = True
        return outcome
    if action == "create":
        state = json.loads((LOCAL / "fixture/state.json").read_text())
        return create(command["alias"], command.get("scopes", ["record-read"]),
                      command.get("domains", [state["domain"]]))
    if action == "revoke":
        target = json.loads((SHARED / "fixture" / (command["target"] + ".json")).read_text())["key_id"]
        if command.get("retained"):
            method, path = "PUT", "/api/v1/revocations/credentials/" + target
        else:
            method, path = "DELETE", "/api/auth/keys/" + target
        status, result = call(method, path, command.get("token", "admin"))
        return {"status": status, "body": result}
    if action == "inventory":
        status, result = call("GET", "/api/auth/keys", command.get("token", "admin"))
        return {"status": status, "body": result}
    if action == "restore-authority":
        path = SHARED / "credentials/api-keys.json"
        temp = path.with_suffix(".restore")
        snapshot = (SHARED / "fixture/authority-before.json").read_bytes()
        store = json.loads(snapshot)
        expected = {}
        for alias in ("warmed", "revoked-admin"):
            identity = json.loads((SHARED / "fixture" / (alias + ".json")).read_text())["key_id"]
            expected[identity] = next(key["active"] for key in store["keys"] if key["id"] == identity)
        assert all(expected.values()), "rollback snapshot must still enable both targets"
        with Path(str(path) + ".lock").open("a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            shutil.copy2(SHARED / "fixture/authority-before.json", temp)
            os.replace(temp, path)
            descriptor = os.open(path.parent, os.O_DIRECTORY)
            os.fsync(descriptor)
            os.close(descriptor)
            assert path.read_bytes() == snapshot
        return {"restored": True, "restored_active_targets": len(expected),
                "snapshot_sha256": hashlib.sha256(snapshot).hexdigest()}
    if action in ("block-save", "unblock-save"):
        path = SHARED / "credentials/api-keys.json.tmp"
        if action == "block-save":
            path.mkdir(mode=0o700)
        else:
            path.rmdir()
        return {"action": action}
    if action in ("hide", "show"):
        name = command["name"]
        if name not in ("credentials", "journal", "checkpoint"):
            raise ValueError("unknown authority directory")
        filename = {"credentials": "api-keys.json", "journal": "revocations.json",
                    "checkpoint": "checkpoint.sha256"}[name]
        visible = SHARED / name / filename
        source = visible
        target = source.with_name(filename + ".hidden")
        if action == "show":
            source, target = target, source
        # Drain any outstanding credential save before changing its path. A save
        # that already read the file could otherwise recreate it after hide.
        guard = visible.with_name(filename + ".lock").open("a+b") if name == "credentials" else nullcontext()
        with guard as lock:
            if name == "credentials":
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            absent_before_restore = path_is_missing(visible) if action == "show" else None
            source.rename(target)
            absent_after_hide = path_is_missing(visible) if action == "hide" else None
        # The writer lock is released before any HTTP outage probe executes.
        return {"action": action, "name": name, "file": filename,
                "absent_after_hide": absent_after_hide,
                "absent_before_restore": absent_before_restore}
    if action == "health":
        status, body = request(PORT, "GET", "/health", "")
        return {"status": status, "body": body}
    if action == "boot":
        return {"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    if action == "process":
        pid = int((LOCAL / "api.pid").read_text())
        os.kill(pid, 0)
        return {"alive": Path(f"/proc/{pid}/stat").read_text().split()[2] != "Z"}
    raise ValueError("unknown scenario action")


if __name__ == "__main__":
    os.umask(0o077)
    command = json.loads(base64.b64decode(sys.argv[1], validate=True))
    try:
        result = execute(command)
    except Exception as error:
        print("A5_RESULT " + json.dumps({"ok": False, "error": type(error).__name__ + ": " + str(error)}), flush=True)
        raise
    print("A5_RESULT " + json.dumps({"ok": True, "result": result}), flush=True)
