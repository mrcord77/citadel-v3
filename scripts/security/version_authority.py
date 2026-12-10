"""Qualify current credential authority at the public version metadata boundary."""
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
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
               CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="10000")
    checks = 0

    def call(method, path, token=admin, data=None, expected=200):
        nonlocal checks
        status, body = request(port, method, path, token, data)
        if status != expected:
            raise RuntimeError(f"authority check {checks + 1}: HTTP {status}, expected {expected}")
        checks += 1
        return body

    with server(api, directory, env) as port:
        parent = None
        for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
            spec = dict(name=kind, key_type=kind)
            if parent:
                spec["parent_id"] = parent
            parent = call("POST", "/api/keys", data=spec, expected=201)["key_id"]
            call("POST", f"/api/keys/{parent}/activate", data={})
            if kind == "Domain":
                domain = parent
        call("POST", f"/api/keys/{parent}/rotate", data={})
        listing = f"/api/v2/kms/keys/{parent}/versions"
        for scope, expected in (("read", 200), ("manage", 403),
                                ("record-read", 403), ("record-write", 403)):
            credential = call("POST", "/api/auth/keys", data={
                "name": "boundary-" + scope, "scopes": [scope], "allowed_domains": [domain]
            }, expected=201)
            token = credential["api_key"]
            page = call("GET", listing + "?page_size=1", token, expected=expected)
            call("GET", listing + "/1", token, expected=expected)
            if scope == "read":
                reader, reader_id = token, credential["key_id"]
                continuation = listing + "?page_token=" + page["next_page_token"]
        call("DELETE", "/api/auth/keys/" + reader_id)
        for path in (listing, listing + "/1", continuation):
            call("GET", path, reader, expected=401)
        call("GET", listing)
    with server(api, directory, env) as port:
        for path in (listing, listing + "/1", continuation):
            call("GET", path, reader, expected=401)
        call("GET", listing)
    print(f"PASS {checks} HTTP checks: version scope matrix, current credential revocation, restart and admin control")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temporary:
        exercise(Path(sys.argv[1]).resolve(), Path(temporary))
