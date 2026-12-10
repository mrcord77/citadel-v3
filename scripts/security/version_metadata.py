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
               CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="10000",
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
    checks = 0
    inventories = {}
    def call(method, path, token, data=None, status=200):
        nonlocal checks
        code, body = request(port, method, path, token, data)
        if code != status:
            raise RuntimeError(f"{method} {path} returned {code}, expected {status}")
        checks += 1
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
        if set(body) != {"key_id", "version", "created_at", "current", "inventory", "disabled"} or (
                body["key_id"], body["version"], body["current"]) != (kid, version, current) or not body["created_at"]:
            raise RuntimeError("Unexpected version metadata")
        assert body["disabled"] is False
        assert body["inventory"] == {"purpose": "envelope-encryption", "algorithm": "citadel-x25519-mlkem768"}
        return body["created_at"]

    with server(api, directory, env) as port:
        root = key("Root")
        domain = key("Domain", root)
        other = key("Domain", root)
        kid = key("DataEncrypting", key("KeyEncrypting", domain))
        # Public mappings at the actual default HTTP boundary. The optional
        # dual-provider creation route is qualified by its owner team.
        for kind, parent, suite_field in [
                ("Root", None, None), ("Domain", root, "wrapping_suite"),
                ("KeyEncrypting", domain, "wrapping_suite"),
                ("DataEncrypting", key("KeyEncrypting", domain), "record_suite"),
                ("HybridIdentity", key("KeyEncrypting", domain), None),
                ("Signing", key("KeyEncrypting", domain), None)]:
            for suite in ([None, "x25519-mlkem768", "p384-mlkem1024"] if suite_field else [None]):
                spec = {"name": "inventory", "key_type": kind}
                if parent:
                    spec["parent_id"] = parent
                if suite:
                    spec[suite_field] = suite
                candidate = call("POST", "/api/keys", admin, spec, 201)["key_id"]
                call("POST", f"/api/keys/{candidate}/activate", admin, {})
                expected = {"purpose": "asymmetric-sign" if kind == "Signing" else
                            "hierarchy-protection" if kind in ("Root", "Domain", "KeyEncrypting") else
                            "envelope-encryption",
                            "algorithm": "ml-dsa-65" if kind == "Signing" else
                            "citadel-p384-mlkem1024" if suite == "p384-mlkem1024" else
                            "citadel-x25519-mlkem768"}
                candidate_path = f"/api/v2/kms/keys/{candidate}/versions"
                inventories[candidate_path] = expected
                assert call("GET", candidate_path + "/1", admin)["inventory"] == expected
                call("POST", f"/api/keys/{candidate}/rotate", admin, {})
                assert [v["inventory"] for v in call("GET", candidate_path, admin)["versions"]] == [expected, expected]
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
        listing = path.rstrip("/")
        first = call("GET", listing + "?page_size=1", reader)
        assert [v["version"] for v in first["versions"]] == [1]
        token = first["next_page_token"]
        assert token and len(token) == 80
        for suffix in ("?page_size=0", "?page_size=101", "?page_size=-1",
                       "?page_token=bad", "?page_token=" + "0" * 80):
            call("GET", listing + suffix, reader, status=400)
        call("GET", listing, "invalid", status=401)
        call("GET", listing, identity("record-read", domain), status=403)
        assert call("GET", listing, identity("read", other), status=404) == denied
        call("GET", listing + "?page_token=" + token, identity("read", domain), status=400)
        sibling = key("DataEncrypting", key("KeyEncrypting", domain))
        call("GET", f"/api/v2/kms/keys/{sibling}/versions?page_token=" + token, reader, status=400)
        call("POST", f"/api/keys/{kid}/rotate", admin, {})
        second = call("GET", listing + "?page_size=1&page_token=" + token, reader)
        assert [v["version"] for v in second["versions"]] == [2]
        assert second["next_page_token"] is None
        all_versions = call("GET", listing, reader)
        assert [v["version"] for v in all_versions["versions"]] == [1, 2, 3]
        assert all_versions["next_page_token"] is None
        for v in all_versions["versions"]:
            assert set(v) == {"key_id", "version", "created_at", "current", "inventory", "disabled"}
            assert v == call("GET", path + str(v["version"]), reader)
    with server(api, directory, env) as port:
        for candidate_path, expected in inventories.items():
            assert [v["inventory"] for v in call("GET", candidate_path, admin)["versions"]] == [expected, expected]
        if verify(1, False) != created_at:
            raise RuntimeError("Historical creation time changed after restart")
        verify(2, False)
        verify(3, True)
        call("GET", listing + "?page_token=" + token, reader, status=400)
        assert [v["version"] for v in call("GET", listing, reader)["versions"]] == [1, 2, 3]
        for _ in range(100):
            call("POST", f"/api/keys/{kid}/rotate", admin, {})
        assert len(call("GET", listing, reader)["versions"]) == 50
        page = call("GET", listing + "?page_size=100", reader)
        assert [v["version"] for v in page["versions"]] == list(range(1, 101))
        tail = call("GET", listing + "?page_token=" + page["next_page_token"], reader)
        assert [v["version"] for v in tail["versions"]] == [101, 102, 103]
        assert tail["next_page_token"] is None
    print(f"PASS {checks} HTTP checks: version lookup and listing, rotation, bounded pages, cursor binding, snapshot upper bound, restart, exact fields and caller isolation")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(sys.argv[1]).resolve(), Path(tmp))
