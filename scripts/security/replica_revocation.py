"""Run against a compiled citadel-api. Only temporary, loopback services are used."""
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def request(port, method, path, key, payload=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        method=method, headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        data=None if payload is None else json.dumps(payload).encode(),
    )
    try:
        response = urllib.request.urlopen(req, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, json.loads(response.read() or b"null")


@contextlib.contextmanager
def server_process(binary, directory, env):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with subprocess.Popen([binary], env=dict(env, CITADEL_DATA_DIR=str(directory), CITADEL_PORT=str(port)),
                          stdout=subprocess.DEVNULL) as process:
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and process.poll() is None:
                try:
                    if request(port, "GET", "/health", "")[0] == 200:
                        break
                except OSError:
                    pass
                time.sleep(.05)
            else:
                raise RuntimeError("replica did not become ready")
            yield port, process
        finally:
            process.terminate()


@contextlib.contextmanager
def server(binary, directory, env):
    with server_process(binary, directory, env) as (port, _):
        yield port


def run(binary, root):
    token = secrets.token_hex(24)
    master = secrets.token_bytes(32)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_MASTER_KEY=master.hex(), CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
               CITADEL_API_KEY_HASH=hmac.new(master, token.encode(), hashlib.sha256).hexdigest())
    a, b = root / "a", root / "b"
    keys = "/api/auth/keys"
    with server(binary, a, env), server(binary, b, env):
        pass
    mount = root / "shared"
    mount.mkdir()
    authority = mount / "api-keys.json"
    authority.write_bytes((a / "api-keys.json").read_bytes())
    env["CITADEL_API_KEYS_PATH"] = str(authority)
    with server(binary, a, env) as first:
        with server(binary, b, env) as second:
            for port in (first, second):
                assert request(port, "GET", keys, token)[0] == 200
            status, result = request(first, "POST", keys, token, {"name": "survivor", "scopes": ["admin"]})
            assert status == 201, status
            survivor = result["api_key"]
            assert request(first, "DELETE", keys + "/ck_bootstrap", survivor)[0] == 200
            status, _ = request(second, "POST", keys, token, {"name": "forbidden", "scopes": ["admin"]})
            assert status == 401, f"post-revocation write on replica B returned {status}"
        with server(binary, b, env) as second:
            assert request(second, "GET", keys, token)[0] == 401
            assert request(second, "GET", keys, survivor)[0] == 200
            # Remove access after startup. No locally cached credential may authorize a write.
            hidden = root / "offline"
            mount.rename(hidden)
            try:
                status, _ = request(second, "POST", keys, survivor, {"name": "offline", "scopes": ["admin"]})
                assert status == 503, status
            finally:
                hidden.rename(mount)
            status, inventory = request(second, "GET", keys, survivor)
            assert status == 200
            names = {item["name"] for item in inventory}
            assert "offline" not in names and "forbidden" not in names and "survivor" in names
            status, created = request(second, "POST", keys, survivor,
                                      {"name": "authorized-after-reconnect", "scopes": ["admin"]})
            assert status == 201
            status, on_first = request(first, "GET", keys, survivor)
            assert status == 200
            assert any(entry["id"] == created["key_id"] and entry["active"] for entry in on_first)
            assert all(entry["name"] not in ("forbidden", "offline") for entry in on_first)
    print("PASS two-process revocation, restart, authority outage and side-effect checks")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        run(str(Path(sys.argv[1]).resolve()), Path(temp))
