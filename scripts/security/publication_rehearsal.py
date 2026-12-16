"""Pause a test-only HTTP service between plaintext recovery and final authorization."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import sys
import tempfile
import time

from location_admission import environment
from replica_revocation import server, request


def exercise(binary, root):
    admin = secrets.token_hex(32)
    env = environment(root, secrets.token_hex(32), admin)
    env.pop("CITADEL_REVOCATION_DIR", None)
    env.pop("CITADEL_CHECKPOINT_DIR", None)
    data = root / "data"
    wrapper = root / "service"
    wrapper.write_text("#!/bin/sh\nexec " + shlex.quote(str(binary)) +
                       " --ignored --exact record_operations::publication_worker --nocapture\n")
    wrapper.chmod(0o700)
    env["CITADEL_TEST_PUBLICATION_BARRIER"] = str(root)
    pause, ready = root / "pause", root / "decrypted"
    policy = root / "policy.json"

    def post(path, body, expected=200):
        code, value = request(port, "POST", path, admin, body)
        if code != expected:
            raise RuntimeError((path, code, expected))
        return value

    with server(wrapper, data, env) as port:
        parent = None
        for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
            body = dict(name="publication", key_type=kind)
            if parent:
                body["parent_id"] = parent
            parent = post("/api/keys", body, 201)["key_id"]
            post(f"/api/keys/{parent}/activate", {})
            if kind == "Domain":
                tenant = parent
        path = "/api/v2/kms"
        for kind, identifier in (("tenants", tenant), ("projects", "billing"), ("locations", "lab"),
                                 ("key-rings", "invoices"), ("keys", parent)):
            path += "/" + kind
            post(path, dict(id=identifier), 201)
            path += "/" + identifier
        worker = post("/api/auth/keys", dict(name="reader", scopes=["record-read"],
                      allowed_domains=[tenant]), 201)
        invoice = secrets.token_hex(32)
        blob = post(f"/api/v1/keys/{parent}/records/abc/encrypt",
                    dict(plaintext=invoice, aad="billing", context="publication"))

    env["CITADEL_RESOURCE_POLICY_PATH"] = str(policy)
    def publish(revision, deny=False):
        rules = [dict(resource=f"tenants/{tenant}", principal=worker["key_id"], effect="deny")] if deny else []
        tmp = root / "next"
        tmp.write_text(json.dumps(dict(revision=revision, rules=rules)))
        tmp.chmod(0o600)
        os.replace(tmp, policy)

    def read(target=None):
        return request(target or port, "POST", "/api/v1/records/abc/decrypt", worker["api_key"],
                       dict(blob=blob, aad="billing", context="publication"))

    checks = []
    def check(label, result, allowed):
        status, value = result
        if allowed:
            assert status == 200 and value["plaintext"] == invoice, (label, status)
        else:
            assert status == 400 and value.get("error") == "operation failed", (label, status)
            assert "plaintext" not in value and invoice not in json.dumps(value)
        checks.append(dict(label=label, status=status, exact_plaintext=allowed))

    publish(1)
    with server(wrapper, data, env) as port, ThreadPoolExecutor(1) as pool:
        check("before", read(), True)
        for label, change in (("unchanged", lambda: None), ("withdrawn", lambda: publish(2, True)),
                              ("revision-only", lambda: publish(4)), ("missing", policy.unlink)):
            ready.unlink(missing_ok=True)
            pause.touch()
            pending = pool.submit(read)
            try:
                deadline = time.monotonic() + 6
                while not ready.exists():
                    if pending.done() or time.monotonic() >= deadline:
                        raise RuntimeError("request never reached post-decrypt boundary")
                    time.sleep(.01)
                change()
            finally:
                pause.unlink()
            check(label, pending.result(), label == "unchanged")
            if label == "withdrawn":
                check("retry denied", read(), False)
                publish(3)
                check("restored", read(), True)
        publish(5)
    with server(wrapper, data, env) as port:
        check("after restart", read(), True)
    peer = root / "peer"
    shutil.copytree(data, peer)
    barrier = root / "second"
    barrier.mkdir()
    peer_env = dict(env, CITADEL_TEST_PUBLICATION_BARRIER=str(barrier))
    other_pause, other_ready = barrier / "pause", barrier / "decrypted"
    with server(wrapper, data, env) as port, server(wrapper, peer, peer_env) as second, ThreadPoolExecutor(2) as pool:
        check("peer before", read(second), True)
        for marker in (ready, other_ready):
            marker.unlink(missing_ok=True)
        pause.touch()
        other_pause.touch()
        pending = [pool.submit(read, target) for target in (port, second)]
        try:
            deadline = time.monotonic() + 6
            while not (ready.exists() and other_ready.exists()):
                if any(job.done() for job in pending) or time.monotonic() >= deadline:
                    raise RuntimeError("both services must reach the barrier")
                time.sleep(.01)
            publish(6, True)
        finally:
            pause.unlink()
            other_pause.unlink()
        for index, job in enumerate(pending):
            check(f"concurrent withdrawal {index}", job.result(), False)
        check("peer retry", read(second), False)
        publish(7)
        check("peer restored", read(second), True)
        check("primary restored", read(), True)
    return dict(result="PASS", checks=checks, binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with tempfile.TemporaryDirectory() as work:
        result = exercise(Path(sys.argv[1]).resolve(), Path(work))
    with Path(sys.argv[2]).open("x") as receipt:
        json.dump(result, receipt, indent=2)
