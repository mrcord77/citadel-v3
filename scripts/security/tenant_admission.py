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
        keys = []
        for tenant in ("alpha", "beta"):
            parent = None
            for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
                body = {"name":tenant+"-"+kind, "key_type":kind}
                if parent:
                    body["parent_id"] = parent
                code, reply = request(port,"POST","/api/keys",admin,body)
                assert code == 201, reply
                parent = reply["key_id"]
                assert request(port,"POST",f"/api/keys/{parent}/activate",admin,{})[0] == 200
            keys.append(parent)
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

    for budget in budgets:
        budget["max_active"] = 2
        budget["operation_limits"] = [{"scope":"record-write","max_active":1}]
    env["CITADEL_TENANT_ADMISSION_JSON"] = json.dumps(budgets)
    env["CITADEL_RATE_LIMIT_BURST"] = "1000"
    for iteration in range(2):
        with server(binary, store, env) as port:
            write_paths = [f"/api/v1/keys/{kid}/records/invoice/encrypt" for kid in keys]
            read_path = "/api/v1/records/invoice/decrypt"
            fields = {"aad":"billing","context":"quota"}
            payload = dict(fields, plaintext=f"invoice cycle {iteration}")
            def write(index, identity):
                return request(port,"POST",write_paths[index],identity["api_key"],payload)
            def read_exact(blob, identity):
                code, reply = request(port,"POST",read_path,identity["api_key"],dict(fields,blob=blob))
                assert code == 200 and reply["plaintext"] == payload["plaintext"]
            code, original = write(0, first)
            assert code == 200, original
            with socket.create_connection(("127.0.0.1",port), timeout=5) as held:
                data = json.dumps(payload).encode()
                headers = (f"POST {write_paths[0]} HTTP/1.1\r\nHost: localhost\r\n"
                           f"Authorization: Bearer {first['api_key']}\r\nContent-Type: application/json\r\n"
                           f"Content-Length: {len(data)}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")
                held.sendall(headers.encode())
                with held.makefile("rb") as stream:
                    assert stream.readline().split()[1] == b"100" and stream.readline()==b"\r\n"
                    for _ in range(4):
                        code, reply = write(0,second)
                        assert code == 503 and reply["error"] == "tenant active request capacity exhausted"
                    read_exact(original,second)
                    code, other = write(1,third)
                    assert code == 200, other
                    read_exact(other,third)
                    held.sendall(data)
                    assert stream.readline().split()[1]==b"200"
                    stream.read()
            code, fresh = write(0,second)
            assert code == 200, fresh
            read_exact(fresh,second)
            print(f"PASS operation session {iteration+1}: four excess writes refused; same-tenant read, second tenant write/read and post-release write/read recovered exact invoices")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(str(Path(sys.argv[1]).resolve()), Path(directory))
