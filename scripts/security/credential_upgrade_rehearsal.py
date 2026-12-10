"""Test an offline upgrade from a real pre-checkpoint credential store."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from replica_revocation import request, server


def run(old_api, candidate, old_cli, root):
    data, journal, checkpoint = (root / name for name in ("data", "journal", "checkpoint"))
    for directory in (data, journal, checkpoint):
        directory.mkdir(mode=0o700)
    token, master = secrets.token_hex(24), secrets.token_bytes(32)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, token.encode(), hashlib.sha256).hexdigest(),
               CITADEL_REPLAY_STORE="file", CITADEL_REVOCATION_DIR=str(journal),
               CITADEL_CHECKPOINT_DIR=str(checkpoint))
    subprocess.run([old_cli, "backup", "init-revocations"], env=dict(env, CITADEL_DATA_DIR=str(data)),
                   check=True, stdout=subprocess.DEVNULL)
    with server(old_api, data, env):
        pass
    authority = root / "authority.json"
    (data / "api-keys.json").rename(authority)
    env["CITADEL_API_KEYS_PATH"] = str(authority)
    route = "/api/auth/keys"
    with server(old_api, data, env) as port:
        status, key = request(port, "POST", route, token, {"name": "retire-before-upgrade", "scopes": ["admin"]})
        assert status == 201
        assert request(port, "GET", route, key["api_key"])[0] == 200
        snapshot = authority.read_bytes()
        assert request(port, "DELETE", route + "/" + key["key_id"], token)[0] == 200
        assert request(port, "GET", route, key["api_key"])[0] == 401
    # This input must really be an earlier format. Stop if the test used a
    # candidate-generated checkpoint or the old writer already retained this ID.
    assert key["key_id"].encode() not in (checkpoint / "checkpoint.sha256").read_bytes()
    with server(candidate, data, env) as port:
        assert request(port, "GET", route, key["api_key"])[0] == 401
        assert request(port, "GET", route, token)[0] == 200
    # All writers are stopped for this restore. The independent checkpoint stays current.
    authority.write_bytes(snapshot)
    with server(candidate, data, env) as port:
        assert request(port, "GET", route, key["api_key"])[0] == 401
        status, inventory = request(port, "GET", route, token)
        assert status == 200
        assert [entry["active"] for entry in inventory if entry["id"] == key["key_id"]] == [False]
    print(json.dumps(dict(pre_upgrade_read=200, pre_upgrade_revoked=401,
                          after_stale_restore=401, surviving_admin=200, retired_listed_inactive=True)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("old_api", "candidate", "old_cli"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        run(args.old_api.resolve(), args.candidate.resolve(), args.old_cli.resolve(), Path(directory))
