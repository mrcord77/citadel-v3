"""Local qualification router for immutable record snapshots with a shared authority."""
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from replica_revocation import request, server_process


class Pool:
    """Only verified processes enter the pool. Never replay an ambiguous request."""
    def __init__(self, challenge):
        self.challenge = challenge
        self.members = []
        self.lock = threading.Lock()
        self.switches = 0

    def enroll(self, port, process):
        if not self.challenge(port):
            return False
        with self.lock:
            self.members.append((port, process))
        return True

    def select(self):
        with self.lock:
            while self.members:
                port, process = self.members[0]
                if process.poll() is None:
                    return port
                self.members.pop(0)
                self.switches += 1
        return None


@contextlib.contextmanager
def router(pool, path):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            status, result = 503, {"error": "unavailable"}
            try:
                length = int(self.headers.get("Content-Length", "0"))
                authorization = self.headers.get("Authorization", "")
                if self.path != path or not authorization.startswith("Bearer ") or not 0 < length <= 65536:
                    raise ValueError
                body = json.loads(self.rfile.read(length))
                port = pool.select()
                if port is not None:
                    status, result = request(port, "POST", path, authorization[7:], body)
            except (ValueError, OSError):
                pass
            data = json.dumps(result).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as gateway:
        thread = threading.Thread(target=gateway.serve_forever, daemon=True)
        thread.start()
        try:
            yield gateway.server_port
        finally:
            gateway.shutdown()
            thread.join()


def exercise(api, root, cycles, evidence):
    if not __debug__ or not 1 <= cycles <= 1000:
        raise ValueError("assertions and a positive cycle budget required")
    master, admin = secrets.token_bytes(32), secrets.token_hex(32)
    env = {k:v for k,v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_MASTER_KEY=master.hex(), CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_RATE_LIMIT_RPS="200", CITADEL_RATE_LIMIT_BURST="2000")
    path = "/api/v1/records/payment/decrypt"
    first, second, stale = [root / name for name in ("a", "b", "stale")]
    message = secrets.token_hex(32)
    with server_process(api, first, env) as (port, _):
        def post(route, body, expected=200):
            code, value = request(port, "POST", route, admin, body)
            assert code == expected, (route, code)
            return value
        parent = None
        for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
            body = dict(name="fixture", key_type=kind)
            if parent:
                body["parent_id"] = parent
            parent = post("/api/keys", body, 201)["key_id"]
            post(f"/api/keys/{parent}/activate", {})
            if kind == "Domain":
                tenant = parent
        readers = [post("/api/auth/keys", dict(name=name, scopes=["record-read"],
                   allowed_domains=[tenant]), 201) for name in ("survivor", "retired")]
    shutil.copytree(first, stale)
    shared = root / "authority"
    shared.mkdir()
    authority = shared / "api-keys.json"
    (first / "api-keys.json").rename(authority)
    env["CITADEL_API_KEYS_PATH"] = str(authority)
    with server_process(api, first, env) as (port, _):
        post(f"/api/keys/{parent}/rotate", {})
        blob = post(f"/api/v1/keys/{parent}/records/payment/encrypt",
                    dict(plaintext=message, aad="ledger", context="payments"))
    shutil.copytree(first, second)
    body = dict(blob=blob, aad="ledger", context="payments")

    def read(port, reader=0):
        return request(port, "POST", path, readers[reader]["api_key"], body)

    def exact(port):
        code, value = read(port)
        return code == 200 and value.get("plaintext") == message

    def denied(port, reader, expected):
        code, value = read(port, reader)
        assert code == expected and (value is None or (isinstance(value, dict) and "plaintext" not in value)), code

    pool = Pool(exact)
    with server_process(api, stale, env) as pair:
        denied(pair[0], 0, 400)
        assert not pool.enroll(*pair)
    times = []
    with contextlib.ExitStack() as stack:
        def start(data):
            pair = stack.enter_context(server_process(api, data, env))
            assert pool.enroll(*pair)
            return pair
        nodes = [start(first), start(second)]
        gateway = stack.enter_context(router(pool, path))
        assert exact(gateway) and read(gateway, 1)[1]["plaintext"] == message
        assert request(nodes[0][0], "DELETE", "/api/auth/keys/" + readers[1]["key_id"], admin)[0] == 200
        denied(gateway, 1, 401)
        for i in range(cycles):
            index = i % 2
            port, process = nodes[index]
            assert pool.select() == port
            begin = time.monotonic()
            process.kill()
            process.wait(timeout=10)
            assert exact(gateway)
            seconds = time.monotonic() - begin
            assert pool.select() == nodes[1-index][0] and seconds < 30
            denied(gateway, 1, 401)
            times.append(seconds)
            nodes[index] = start((first, second)[index])
            denied(nodes[index][0], 1, 401)
            print(json.dumps(dict(cycle=i+1, seconds=seconds, exact=True, revoked_denied=True,
                                  rejoined_denied=True)), file=evidence, flush=True)
        assert pool.switches == cycles
        hidden = root / "offline"
        shared.rename(hidden)
        try:
            denied(gateway, 0, 503)
        finally:
            hidden.rename(shared)
        assert exact(gateway)
        for _, process in nodes:
            process.kill()
            process.wait(timeout=10)
        denied(gateway, 0, 503)
        start(first)
        assert exact(gateway)
        denied(gateway, 1, 401)
    return dict(result="PASS", cycles=cycles, maximum_seconds=max(times),
                api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest(),
                stale_refused=True, authority_loss_closed=True, total_outage_closed=True,
                scope="local read-only router, known process death, immutable snapshots")


if __name__ == "__main__":
    api, count, directory = sys.argv[1:]
    out = Path(directory)
    out.mkdir(exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp, (out / "cycles.jsonl").open("x") as log:
        result = exercise(str(Path(api).resolve()), Path(tmp), int(count), log)
    (out / "receipt.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result), flush=True)
