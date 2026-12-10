"""Check native version metadata over HTTP, including rotation, isolation and restart."""
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sys
import tempfile

from replica_revocation import request, server


def exercise(api, directory):
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
    def call(method, path, token, data=None, status=200):
        code, body = request(port, method, path, token, data)
        if code != status:
            raise RuntimeError(f"{method} {path} returned {code}, expected {status}")
        return body

    def key(kind, parent=None):
        spec = {"name": kind + secrets.token_hex(4), "key_type": kind}
        if parent:
            spec["parent_id"] = parent
        kid = call("POST", "/api/keys", admin, spec, 201)["key_id"]
        call("POST", f"/api/keys/{kid}/activate", admin, {})
        return kid

    def identity(scope, domain):
        return call("POST", "/api/auth/keys", admin, {
            "name": secrets.token_hex(4), "scopes": [scope], "allowed_domains": [domain]
        }, 201)["api_key"]

    def verify(version, current):
        body = call("GET", path + str(version), reader)
        if set(body) != {"key_id", "version", "created_at", "current"} or (
                body["key_id"], body["version"], body["current"]) != (kid, version, current) or not body["created_at"]:
            raise RuntimeError("Unexpected version metadata")
        return body["created_at"]

    with server(api, directory, env) as port:
        root = key("Root")
        domain = key("Domain", root)
        other = key("Domain", root)
        kid = key("DataEncrypting", key("KeyEncrypting", domain))
        path = f"/api/v2/kms/keys/{kid}/versions/"
        reader = identity("read", domain)
        created_at = verify(1, True)
        denied = call("GET", path+"1", identity("read", other), status=404)
        absent = call("GET", path+"2", reader, status=404)
        if denied != absent:
            raise RuntimeError("Unavailable versions returned different response bodies")
        call("GET", path+"1", identity("record-read", domain), status=403)
        call("GET", path+"1", "invalid", status=401)
        call("POST", f"/api/keys/{kid}/rotate", admin, {})
        verify(2, True)
        verify(1, False)
    with server(api, directory, env) as port:
        if verify(1, False) != created_at:
            raise RuntimeError("Historical creation time changed after restart")
        verify(2, True)
    print("PASS version lookup, rotation, historical metadata, restart, withheld fields and caller isolation")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(sys.argv[1]).resolve(), Path(tmp))
