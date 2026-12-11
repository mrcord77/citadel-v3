"""Exercise persistent KMS metadata, tenant isolation, paging and competing updates."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import urllib.error
import urllib.request

from replica_revocation import server


def request(port, method, path, credential, payload=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
        headers={"Authorization": f"Bearer {credential}", "Content-Type": "application/json"},
        data=None if payload is None else json.dumps(payload).encode())
    try:
        response = urllib.request.urlopen(req, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read()
        try:
            body = json.loads(raw or b"null")
        except ValueError:
            body = {"raw": raw.decode(errors="replace")}
        return response.status, body


def exercise(binary, root):
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_RATE_LIMIT_BURST="10000")
    count = 0

    def call(port, method, path, credential, payload=None, expected=200):
        nonlocal count
        status, body = request(port, method, path, credential, payload)
        assert status == expected, (method, path, status, expected, body)
        count += 1
        return body

    def key(port, kind, parent=None):
        spec = {"name": "collections-" + secrets.token_hex(4), "key_type": kind}
        if parent:
            spec["parent_id"] = parent
        identity = call(port, "POST", "/api/keys", admin, spec, 201)["key_id"]
        call(port, "POST", f"/api/keys/{identity}/activate", admin, {})
        return identity

    base = "/api/v2/kms/tenants"
    with server(binary, root, env) as port:
        parent = key(port, "Root")
        domains = [key(port, "Domain", parent) for _ in range(2)]
        scoped = []
        for domain in domains:
            scoped.append(call(port, "POST", "/api/auth/keys", admin, {
                "name": domain, "scopes": ["read", "manage"], "allowed_domains": [domain]
            }, 201))
        reader = call(port, "POST", "/api/auth/keys", admin, {
            "name": "read-only", "scopes": ["read"], "allowed_domains": [domains[0]]
        }, 201)
        credential = scoped[0]["api_key"]
        other = scoped[1]["api_key"]
        for domain, identity in zip(domains, scoped):
            created = call(port, "POST", base, identity["api_key"], {"id": domain}, 201)
            assert created["tenant_id"] == domain and created["revision"] == 1
        call(port, "POST", base, admin, {"id": parent}, 404)
        call(port, "POST", base, credential, {"id": domains[1]}, 403)
        a = base + "/" + domains[0]
        b = base + "/" + domains[1]
        call(port, "GET", b, credential, expected=403)
        call(port, "PATCH", b, credential, {"expected_revision": 1, "labels": {}}, 403)
        assert [r["id"] for r in call(port, "GET", base, credential)["resources"]] == [domains[0]]
        projects = a + "/projects"
        for project in ["accounts", "claims", "research"]:
            call(port, "POST", projects, credential, {"id": project}, 201)
        first = call(port, "GET", projects + "?page_size=2", credential)
        assert [r["id"] for r in first["resources"]] == ["accounts", "claims"]
        second = call(port, "GET", projects + "?page_size=2&page_token=" + first["next_page_token"], credential)
        assert [r["id"] for r in second["resources"]] == ["research"] and second["next_page_token"] is None
        call(port, "GET", projects + "?page_size=0", credential, expected=400)
        call(port, "GET", projects + "?page_size=101", credential, expected=400)
        call(port, "GET", projects + "?page_token=a%2Fb", credential, expected=400)
        call(port, "POST", projects, reader["api_key"], {"id": "denied"}, 403)
        call(port, "PATCH", projects + "/accounts", reader["api_key"], {"expected_revision": 1, "labels": {}}, 403)
        call(port, "POST", b + "/projects", credential, {"id": "denied"}, 403)
        call(port, "POST", projects + "/missing/locations", credential, {"id": "us-central1"}, 404)
        project = projects + "/accounts"
        locations = project + "/locations"
        call(port, "POST", locations, credential, {"id": "us-central1"}, 201)
        rings = locations + "/us-central1/key-rings"
        ring = rings + "/invoices"
        original = call(port, "POST", rings, credential, {"id": "invoices", "labels": {"team": "finance"}}, 201)
        call(port, "POST", rings, credential, {"id": "invoices"}, 409)
        call(port, "POST", rings, credential, {"id": "../escape"}, 400)
        call(port, "PATCH", ring, credential, {"expected_revision": 1, "labels": {}, "id": "changed"}, 422)
        call(port, "PATCH", ring, credential, {"expected_revision": 1, "labels": {"a": "x" * 257}}, 400)
        with ThreadPoolExecutor(max_workers=2) as workers:
            outcomes = list(workers.map(lambda label: request(port, "PATCH", ring, credential,
                {"expected_revision": 1, "labels": {"winner": label}}), ["one", "two"]))
        assert sorted(code for code, _ in outcomes) == [200, 409], outcomes
        updated = call(port, "GET", ring, credential)
        assert updated["revision"] == 2 and updated["name"] == original["name"]
        assert updated["tenant_id"] == original["tenant_id"]
        call(port, "GET", ring, other, expected=403)
        call(port, "GET", locations, other, expected=403)
        call(port, "POST", rings, other, {"id": "denied"}, 403)
        print("PASS tenant binding, hierarchy, bounded pagination, scoped denial and competing patch", flush=True)

    before = json.loads((root / "resource-collections.json").read_text())
    with server(binary, root, env) as port:
        assert call(port, "GET", ring, credential) == updated
        assert call(port, "GET", locations + "/us-central1", credential)["kind"] == "locations"
        call(port, "DELETE", "/api/auth/keys/" + scoped[0]["key_id"], admin)
        call(port, "PATCH", ring, credential, {"expected_revision": 2, "labels": {}}, 401)
        call(port, "GET", ring, credential, expected=401)
        catalog = root / "resource-collections.json"
        retained = root / "resource-collections.retained"
        catalog.replace(retained)
        catalog.mkdir()
        try:
            call(port, "PATCH", ring, admin, {"expected_revision": 2, "labels": {"lost": "write"}}, 503)
        finally:
            catalog.rmdir()
            retained.replace(catalog)
        call(port, "GET", ring, admin, expected=503)
    after = json.loads((root / "resource-collections.json").read_text())
    assert after == before, "denied mutation changed catalog"
    print("PASS restart preserves complete catalog and revoked credential cannot read or mutate", flush=True)
    with server(binary, root, env) as port:
        assert call(port, "GET", ring, admin) == updated
    print("PASS uncertain persistence denies further requests until restart reloads durable catalog", flush=True)
    catalog = root / "resource-collections.json"
    catalog.write_text('{"schema_version":999,"resources":{}}')
    proc = subprocess.run([binary], env=dict(env, CITADEL_DATA_DIR=str(root), CITADEL_PORT="0"),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    assert proc.returncode != 0 and "999" in catalog.read_text(), "invalid catalog was accepted or overwritten"
    print(f"PASS invalid catalog refuses startup and preserves original; {count} HTTP status checks", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        exercise(args.binary.resolve(), Path(directory))
