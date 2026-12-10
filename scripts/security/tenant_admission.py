"""Verify shared tenant concurrency budgets with a real API and held request body."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import sys
import tempfile

from replica_revocation import request, server


def run(binary, store):
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
    with server(binary, store, env) as port:
        def mint(name):
            code, body = request(port, "POST", "/api/auth/keys", admin, dict(name=name, scopes=["admin"]))
            assert code == 201, code
            return body
        first, second, third, missing = [mint(name) for name in ("alpha-writer","alpha-reader","beta","unassigned")]
    budgets = [{"tenant": "alpha", "max_active": 1, "credentials": [first["key_id"], second["key_id"]]},
               {"tenant": "beta", "max_active": 1, "credentials": [third["key_id"]]}]
    env["CITADEL_TENANT_ADMISSION_JSON"] = json.dumps(budgets)
    for iteration in range(2):
        with server(binary, store, env) as port:
            def read(key):
                return request(port, "GET", "/api/auth/keys", key)
            assert read(missing["api_key"])[0] == 403
            assert read(admin)[0] == 403
            assert read("invalid")[0] == 401
            with socket.create_connection(("127.0.0.1",port), timeout=5) as held:
                payload = json.dumps({"name": f"admitted-{iteration}", "key_type": "Root"}).encode()
                headers = (f"POST /api/keys HTTP/1.1\r\nHost: localhost\r\n"
                           f"Authorization: Bearer {first['api_key']}\r\nContent-Type: application/json\r\n"
                           f"Content-Length: {len(payload)}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")
                held.sendall(headers.encode())
                reader = held.makefile("rb")
                with reader:
                    assert reader.readline().split()[1] == b"100"
                    assert reader.readline() == b"\r\n"
                    status, body = read(second["api_key"])
                    assert status == 503 and body["error"] == "tenant active request capacity exhausted"
                    assert read(third["api_key"])[0] == 200
                    held.sendall(payload)
                    assert reader.readline().split()[1] == b"201"
                    reader.read()
            assert read(second["api_key"])[0] == 200
            print(f"PASS session {iteration+1}: sibling credential shares cap, second tenant served, "
                  "request completes, released capacity reusable, unassigned credentials denied")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(str(Path(sys.argv[1]).resolve()), Path(directory))

