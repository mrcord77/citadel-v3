"""Exercise offline recovery and actual key use with pre-revocation backup bytes."""
import argparse
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from replica_revocation import request, server


def run(api, cli, initializer, root):
    master, token = secrets.token_bytes(32), secrets.token_hex(24)
    source, restored = root / "original", root / "restored"
    journal, checkpoint = root / "history", root / "witness"
    journal.mkdir()
    checkpoint.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_MASTER_KEY=master.hex(), CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
               CITADEL_API_KEY_HASH=hmac.new(master, token.encode(), hashlib.sha256).hexdigest(),
               CITADEL_REVOCATION_DIR=str(journal), CITADEL_CHECKPOINT_DIR=str(checkpoint),
               CITADEL_RATE_LIMIT_BURST="1000")

    def command(binary, data, *args, success=True):
        proc = subprocess.run([binary, *args], env=dict(env, CITADEL_DATA_DIR=str(data)),
                              capture_output=True, text=True, timeout=30)
        assert (proc.returncode == 0) == success, (args, proc.returncode, proc.stderr)
        return proc

    command(initializer, source, "backup", "init-revocations")
    command(initializer, source, "backup", "init-revocations", success=False)
    journal_file = journal / "revocations.json"
    stale = journal_file.read_bytes()

    def create(port, name, kind, parent=None):
        payload = {"name": name, "key_type": kind}
        if parent:
            payload["parent_id"] = parent
        status, body = request(port, "POST", "/api/keys", token, payload)
        assert status == 201, body
        kid = body["key_id"]
        assert request(port, "POST", f"/api/keys/{kid}/activate", token, {})[0] == 200
        return kid

    def use(port, kid):
        return request(port, "POST", f"/api/keys/{kid}/encrypt", token,
                       {"plaintext": "recovery control", "aad": "test", "context": "fixture"})[0]

    with server(api, source, env) as port:
        top = create(port, "root", "Root")
        domain = create(port, "domain", "Domain", top)
        kek = create(port, "kek", "KeyEncrypting", domain)
        revoked, destroyed, control = [create(port, name, "DataEncrypting", kek)
                                       for name in ("revoked", "destroyed", "control")]
        archived = {}
        for kid in (revoked, destroyed, control):
            # Keep each envelope unread until recovery to avoid replay rejection.
            plaintext = f"recovery record {secrets.token_hex(24)}\n\u03bb"
            status, envelope = request(port, "POST", f"/api/keys/{kid}/encrypt", token,
                                       {"plaintext": plaintext, "aad": "archive", "context": "pre-loss"})
            assert status == 200 and envelope["ciphertext_hex"]
            archived[kid] = (plaintext.encode("utf-8"), envelope)
    archive = root / "before.ctdlbak"
    command(cli, source, "backup", "create", archive)
    with server(api, source, env) as port:
        for kid in (revoked, destroyed):
            assert request(port, "POST", f"/api/keys/{kid}/revoke", token, {"reason": "retire fixture"})[0] == 200
        assert request(port, "POST", f"/api/keys/{destroyed}/destroy", token, {})[0] == 200
    command(cli, restored, "backup", "restore", archive)
    with server(api, restored, env) as port:
        assert use(port, control) == 200
        for kid in (revoked, destroyed):
            status = use(port, kid)
            assert status in (400, 403, 404), f"restored terminal key accepted or mishandled: HTTP {status}"
            assert not (restored / "keys" / f"{kid}.json").exists()
        for kid, (original, envelope) in archived.items():
            status, body = request(port, "POST", "/api/decrypt", token,
                                   {"blob": envelope, "aad": "archive", "context": "pre-loss"})
            if kid == control:
                assert status == 200 and body["plaintext"].encode("utf-8") == original, (
                    "surviving key did not recover the original pre-loss bytes", status)
            else:
                assert status in (400, 403, 404) and "plaintext" not in body, (
                    "terminal key released archived plaintext or returned an unexpected error", status)
        current = journal_file.read_bytes()
        for condition in ("missing", "rolled-back"):
            if condition == "missing":
                journal_file.unlink()
            else:
                journal_file.write_bytes(stale)
            assert request(port, "GET", "/health", token)[0] == 503
            assert use(port, control) == 503
            command(cli, root / condition, "backup", "restore", archive, success=False)
            assert not (root / condition / "keys").exists()
            journal_file.write_bytes(current)
            assert use(port, control) == 200
    # A bound backup cannot silently fall back to legacy recovery.
    env_without_authority = dict(env)
    del env_without_authority["CITADEL_REVOCATION_DIR"]
    del env_without_authority["CITADEL_CHECKPOINT_DIR"]
    def refuse_restore(environment, backup):
        destination = root / "refused"
        result = subprocess.run([cli, "backup", "restore", str(backup)], capture_output=True,
                                env=dict(environment, CITADEL_DATA_DIR=str(destination)), timeout=15)
        assert result.returncode != 0 and not (destination / "keys").exists()
    refuse_restore(env_without_authority, archive)
    wrong = dict(env)
    for name in ("CITADEL_REVOCATION_DIR", "CITADEL_CHECKPOINT_DIR"):
        directory = root / name
        directory.mkdir()
        wrong[name] = str(directory)
    subprocess.run([cli, "backup", "init-revocations"], check=True,
                   env=dict(wrong, CITADEL_DATA_DIR=str(root / "other")))
    refuse_restore(wrong, archive)
    modified = bytearray(archive.read_bytes())
    assert modified[7] == 2
    modified[7] = 1
    downgraded = root / "downgraded.ctdlbak"
    downgraded.write_bytes(modified)
    refuse_restore(env_without_authority, downgraded)
    journal_file.write_bytes(stale)
    startup = subprocess.run([api], env=dict(env, CITADEL_DATA_DIR=str(restored), CITADEL_PORT="0"),
                             timeout=15, capture_output=True)
    assert startup.returncode and b"checkpoint" in startup.stderr
    print("PASS exact pre-loss plaintext recovered only for the surviving key; terminal keys, outage and rollback denied")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("api")
    parser.add_argument("cli")
    parser.add_argument("--initializer", help="fixture setup binary when comparing against pre-feature code")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        run(args.api, args.cli, args.initializer or args.cli, Path(tmp))
