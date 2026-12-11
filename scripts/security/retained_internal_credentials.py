"""Verify retained credential denial for restored internal and shared credential tables."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile

from replica_revocation import request, server


def exercise(api, cli, output):
    checks = []

    def check(name, value):
        if not value:
            raise AssertionError(name)
        checks.append(name)
        print("PASS", name, flush=True)

    for profile in ("internal", "external"):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            data, journal, checkpoint = (root / name for name in ("data", "journal", "checkpoint"))
            for directory in (data, journal, checkpoint):
                directory.mkdir()
            master, admin = secrets.token_bytes(32), secrets.token_hex(24)
            env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
            env.update(CITADEL_MASTER_KEY=master.hex(), CITADEL_ENV="production",
                       CITADEL_REPLAY_STORE="file",
                       CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
                       CITADEL_REVOCATION_DIR=str(journal), CITADEL_CHECKPOINT_DIR=str(checkpoint))
            subprocess.run([cli, "backup", "init-revocations"], env=dict(env, CITADEL_DATA_DIR=str(data)),
                           check=True, stdout=subprocess.DEVNULL)
            if profile == "external":
                with server(api, data, env):
                    pass
                authority = root / "credentials.json"
                (data / "api-keys.json").rename(authority)
                env["CITADEL_API_KEYS_PATH"] = str(authority)
            else:
                authority = data / "api-keys.json"

            def call(port, method, path, token, body=None, expected=200):
                code, result = request(port, method, path, token, body)
                check(profile + " " + method + " " + path + " status " + str(expected), code == expected)
                if expected >= 400:
                    check(profile + " denied response contains no plaintext",
                          not isinstance(result, dict) or "plaintext" not in result)
                return result

            with server(api, data, env) as port:
                parent = None
                for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
                    spec = dict(name="retention-" + kind, key_type=kind)
                    if parent:
                        spec["parent_id"] = parent
                    parent = call(port, "POST", "/api/keys", admin, spec, 201)["key_id"]
                    call(port, "POST", f"/api/keys/{parent}/activate", admin, {})
                    if kind == "Domain":
                        domain = parent

                def identity(name):
                    return call(port, "POST", "/api/auth/keys", admin,
                                dict(name=name, scopes=["record-read"], allowed_domains=[domain]), 201)

                victim, survivor = identity("revoked-reader"), identity("surviving-reader")
                message = "Retained original invoice " + secrets.token_hex(24)
                associated = dict(aad="retention", context="internal-table")
                blob = call(port, "POST", f"/api/v1/keys/{parent}/records/invoice/encrypt",
                            admin, dict(associated, plaintext=message))
                payload = dict(associated, blob=blob)
                record = "/api/v1/records/invoice/decrypt"
                original = call(port, "POST", record, victim["api_key"], payload)
                check(profile + " exact initial message", original["plaintext"] == message)
            stale = root / "stale"
            shutil.copytree(data, stale)
            stale_authority = authority.read_bytes()
            with server(api, data, env) as port:
                offline = root / "checkpoint-offline"
                checkpoint.rename(offline)
                try:
                    call(port, "DELETE", "/api/auth/keys/" + victim["key_id"], admin, expected=503)
                finally:
                    offline.rename(checkpoint)
                check(profile + " failed revocation preserves valid access",
                      call(port, "POST", record, victim["api_key"], payload)["plaintext"] == message)
                journal_offline = root / "journal-offline"
                journal.rename(journal_offline)
                try:
                    call(port, "DELETE", "/api/auth/keys/" + victim["key_id"], admin)
                finally:
                    journal_offline.rename(journal)
                call(port, "POST", record, victim["api_key"], payload, 401)
                operation = "/api/v1/revocations/credentials/" + victim["key_id"]
                call(port, "PUT", operation, admin)
                call(port, "PUT", operation, admin)
                call(port, "GET", operation, admin)
            restored = root / "restored"
            shutil.copytree(stale, restored)
            if profile == "external":
                authority.write_bytes(stale_authority)
            with server(api, restored, env) as port:
                call(port, "POST", record, victim["api_key"], payload, 401)
                valid = call(port, "POST", record, survivor["api_key"], payload)
                check(profile + " surviving reader recovers exact original after stale restore",
                      valid["plaintext"] == message)
                call(port, "GET", operation, admin)
            unavailable = root / "checkpoint-offline"
            checkpoint.rename(unavailable)
            try:
                proc = subprocess.run([api], env=dict(env, CITADEL_DATA_DIR=str(restored), CITADEL_PORT="0"),
                                      capture_output=True, timeout=30)
                check(profile + " startup refuses missing retained checkpoint", proc.returncode != 0)
            finally:
                unavailable.rename(checkpoint)
    report = dict(result="PASS", checks=checks, api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
                  cli_sha256=hashlib.sha256(cli.read_bytes()).hexdigest(),
                  scope="Fresh configured retained-authority denial and exact recovery on one WSL2 host",
                  limit="Checkpoint and journal retained independently from restored data. No claim when all authority state is rolled back.")
    output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api", type=Path)
    parser.add_argument("cli", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    exercise(args.api.resolve(), args.cli.resolve(), args.output.resolve())
