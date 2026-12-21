"""Bounded loopback read gateway for qualified immutable replicas.

The challenge must consult the current retained authority and reject stale keys
and credentials. Run it on every request, including after a successful read.
Never use this gateway for writes or with independently copied credential stores.
"""
import contextlib
import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
def request(port, method, path, key, body=None):
    """Contact only the enrolled loopback port. Never redirect a bearer credential."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = "Bearer " + key
        conn.request(method, path, body=None if body is None else json.dumps(body), headers=headers)
        response = conn.getresponse()
        raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("response too large")
        return response.status, json.loads(raw or b"null")
    finally:
        conn.close()



class Pool:
    def __init__(self, challenge):
        self.challenge = challenge
        self.members = []
        self.lock = threading.Lock()
        self.switches = 0

    def enroll(self, port, process):
        if not self.challenge(port):
            return False
        with self.lock:
            if any(p == port for p, _ in self.members):
                return False
            self.members.append((port, process))
        return True

    def candidates(self):
        with self.lock:
            return tuple(self.members)

    def eligible(self, port, process):
        try:
            return (process.poll() is None
                    and request(port, "GET", "/health", "")[0] == 200
                    and self.challenge(port))
        except (OSError, ValueError, http.client.HTTPException):
            return False

    def read(self, path, key, body):
        # A finite snapshot limits attempts even when membership changes.
        for port, process in self.candidates():
            if not self.eligible(port, process):
                continue
            try:
                status, value = request(port, "POST", path, key, body)
            except (OSError, ValueError, http.client.HTTPException):
                self.switches += 1
                continue
            if status == 503:
                self.switches += 1
                continue
            if status != 200:
                # No secondary attempt after an authorization rejection. Do not
                # forward arbitrary error bodies from a replica.
                return (status if 400 <= status < 600 else 503), {"error": "unavailable"}
            if not isinstance(value, dict) or not self.eligible(port, process):
                return 503, {"error": "unavailable"}
            return status, value
        return 503, {"error": "unavailable"}


@contextlib.contextmanager
def router(pool, path):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            status, value = 503, {"error": "unavailable"}
            try:
                length = int(self.headers.get("Content-Length", "0"))
                auth = self.headers.get("Authorization", "")
                if (self.path != path or len(self.headers.get_all("Authorization", [])) != 1
                        or len(self.headers.get_all("Content-Length", [])) != 1
                        or not auth.startswith("Bearer ") or not auth[7:].strip()
                        or self.headers.get("Transfer-Encoding")
                        or not 0 < length <= 65536):
                    raise ValueError("invalid read")
                self.connection.settimeout(10)
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError("short read")
                body = json.loads(raw)
                if not isinstance(body, dict):
                    raise ValueError("invalid object")
                status, value = pool.read(path, auth[7:], body)
            except (ValueError, OSError):
                pass
            payload = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as service:
        thread = threading.Thread(target=service.serve_forever, daemon=True)
        thread.start()
        try:
            yield service.server_port
        finally:
            service.shutdown()
            thread.join()
