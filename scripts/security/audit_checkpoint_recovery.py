"""Verify API startup and invoice recovery with an independently retained audit prefix."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from replica_revocation import request, server


def exercise(api, cli, root):
    master, admin = secrets.token_bytes(32), secrets.token_hex(32)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    data, journal, revocation_checkpoint = (root / s for s in ("data", "journal", "revocations"))
    for path in (data, journal, revocation_checkpoint):
        path.mkdir()
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
               CITADEL_DATA_DIR=str(data), CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_REVOCATION_DIR=str(journal), CITADEL_CHECKPOINT_DIR=str(revocation_checkpoint))
    subprocess.run([cli, "backup", "init-revocations"], env=env, check=True, capture_output=True)
    log = data / "citadel-audit.jsonl"
    anchor = root / "trusted-observation.json"
    checks = []

    def post(port, path, body, expected):
        status, value = request(port, "POST", path, admin, body)
        assert status == expected, (path, status)
        return value

    with server(api, data, env) as port:
        parent = None
        for kind in ("Root", "Domain", "KeyEncrypting", "Symmetric"):
            body = {"name": "billing", "key_type": kind}
            if parent:
                body["parent_id"] = parent
            parent = post(port, "/api/keys", body, 201)["key_id"]
            post(port, "/api/keys/" + parent + "/activate", {}, 200)
        base = "/api/v2/kms/keys/" + parent
        stale = log.read_bytes()
        message = b"Invoice 101\x00\xff"
        blob = post(port, base + "/symmetric-encrypt", {"plaintext_hex": message.hex(), "aad_hex": "55"}, 200)
    current = log.read_bytes()
    lines = current.splitlines()
    receipt = {"record_count": len(lines), "sha256": hashlib.sha256(lines[-1]).hexdigest()}
    assert len(stale.splitlines()) < len(lines)
    anchor.write_text(json.dumps(receipt))
    env["CITADEL_AUDIT_CHECKPOINT_PATH"] = str(anchor)

    def exact():
        with server(api, data, env) as port:
            value = post(port, base + "/symmetric-decrypt", {"blob": blob, "aad_hex": "55"}, 200)
            assert bytes.fromhex(value["plaintext_hex"]) == message

    def refused(label):
        proc = subprocess.run([api], env=dict(env, CITADEL_PORT="0"), capture_output=True, timeout=10)
        assert proc.returncode == 1 and b"Audit chain recovery failed" in proc.stderr, (label, proc.returncode, proc.stderr[-500:])
        checks.append({"case": label, "exit": proc.returncode})

    exact()
    checks.append("exact invoice under retained prefix")
    exact()
    checks.append("grew after prefix and retained exact invoice")
    extended = log.read_bytes()
    for label, modified in [("older valid log", stale), ("empty log", b""), ("corruption after checkpoint", extended + b"{")]:
        log.write_bytes(modified)
        refused(label)
        assert log.read_bytes() == modified
    log.unlink()
    refused("missing log")
    assert not log.exists()
    log.write_bytes(extended)
    for label, content in [("different digest", json.dumps(dict(receipt, sha256="0" * 64))),
                           ("missing count", "{}"), ("malformed checkpoint", "{"),
                           ("zero count", json.dumps(dict(receipt, record_count=0))),
                           ("oversize checkpoint", " " * 1025)]:
        anchor.write_text(content)
        refused(label)
    anchor.unlink()
    refused("missing checkpoint")
    anchor.mkdir()
    refused("directory used as checkpoint")
    anchor.rmdir()
    if hasattr(os, "mkfifo"):
        os.mkfifo(anchor)
        refused("FIFO with no writer used as checkpoint")
        anchor.unlink()
    anchor.write_text(json.dumps(receipt))
    exact()
    checks.append("exact invoice after valid files restored")
    return dict(result="PASS", checks=checks, record_count=receipt["record_count"],
                api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
                cli_sha256=hashlib.sha256(cli.read_bytes()).hexdigest())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions must be enabled")
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(exercise(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(temp)), indent=2))