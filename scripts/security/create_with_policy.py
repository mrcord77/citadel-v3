"""Check retry identity and inherited denials together through the real API."""
import concurrent.futures
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from general_key_creation import request
from replica_revocation import server_process


def exercise(api, cli, directory):
    master, admin = secrets.token_bytes(32), secrets.token_hex(32)
    data = directory / "data"
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_REPLAY_STORE="file", CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="1000")
    for var, name in [("CITADEL_REVOCATION_DIR", "journal"), ("CITADEL_CHECKPOINT_DIR", "checkpoint")]:
        (directory / name).mkdir()
        env[var] = str(directory / name)
    subprocess.run([cli, "backup", "init-revocations"], env=dict(env, CITADEL_DATA_DIR=str(data)), check=True, capture_output=True)
    results = []

    def call(method, path, expected, body=None, token=None, operation=None):
        status, result = request(port, method, path, token or admin, body, operation)
        assert status == expected, (method, path, status, expected)
        results.append([method, path, status])
        return result

    def key(kind, parent=None):
        body = {"key_type": kind, "name": "billing"}
        if parent:
            body["parent_id"] = parent
        kid = call("POST", "/api/keys", 201, body)["key_id"]
        call("POST", f"/api/keys/{kid}/activate", 200, {})
        return kid

    with server_process(api, data, env) as (port, _):
        tenant = key("Domain", key("Root"))
        kek = key("KeyEncrypting", tenant)
        worker = call("POST", "/api/auth/keys", 201, {"name": "issuer", "scopes": ["manage", "read", "record-read", "record-write"], "allowed_domains": [tenant]})
        path = "/api/v2/kms"
        for collection, resource in [("tenants", tenant), ("projects", "billing"), ("locations", "lab"), ("key-rings", "invoices"), ("keys", kek)]:
            path += "/" + collection
            call("POST", path, 201, {"id": resource})
            path += "/" + resource

    policy = directory / "policy.json"
    env["CITADEL_RESOURCE_POLICY_PATH"] = str(policy)

    def publish(revision, rules):
        new = policy.with_suffix(".new")
        new.write_text(json.dumps({"revision": revision, "rules": rules}))
        new.chmod(0o600)
        new.replace(policy)

    publish(1, [])
    body = {"name": "issued-key", "key_type": "DataEncrypting", "parent_id": kek}
    token = worker["api_key"]
    with server_process(api, data, env) as (port, _):
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            identities = list(pool.map(lambda _: call("POST", "/api/keys", 201, body, token, "invoice-op")["key_id"], range(4)))
        assert len(set(identities)) == 1
        kid = identities[0]
        status_path = "/api/v2/kms/key-creation-operations/invoice-op"
        assert call("GET", status_path, 200, token=token)["result"] == {"key_id":kid}
        call("POST", f"/api/keys/{kid}/activate", 200, {}, token)
        record = call("POST", f"/api/v1/keys/{kid}/records/invoice/encrypt", 200, {"plaintext":"invoice 931 paid","context":"test","aad":"tenant"}, token)
        read = {"blob":record,"context":"test","aad":"tenant"}
        assert call("POST","/api/v1/records/invoice/decrypt",200,read,token)["plaintext"] == "invoice 931 paid"
        material = data / "keys" / (kid + ".json")
        def versions():
            return hashlib.sha256(json.dumps(json.loads(material.read_bytes())["versions"],sort_keys=True).encode()).hexdigest()
        fingerprint = versions()
        publish(2, [{"resource":f"tenants/{tenant}/projects/billing","principal":worker["key_id"],"effect":"deny"}])
        call("GET",status_path,403,token=token)
        call("POST","/api/v1/records/invoice/decrypt",400,read,token)
        for op in ("invoice-op","second-invoice"):
            call("POST","/api/keys",403,body,token,op)
        assert len(json.loads((data/"resource-collections.json").read_bytes())["creations"]) == 1
    with server_process(api, data, env) as (port, _):
        call("GET",status_path,403,token=token)
        call("POST","/api/keys",403,body,token,"invoice-op")
        publish(3, [])
        assert call("GET",status_path,200,token=token)["result"] == {"key_id":kid}
        assert call("POST","/api/keys",201,body,token,"invoice-op")["key_id"] == kid
        assert call("POST","/api/v1/records/invoice/decrypt",200,read,token)["plaintext"] == "invoice 931 paid"
        assert versions() == fingerprint
        reservations = len(json.loads((data / "resource-collections.json").read_bytes())["creations"])
        assert reservations == 1
    return dict(result="PASS", operation_status_checks=4, http=results, identities_returned=len(identities), unique_identities=len(set(identities)), final_reservations=reservations, exact_message=True, identical_key_versions=True, api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest())


if __name__ == "__main__":
    api, cli, out = map(Path, sys.argv[1:])
    with tempfile.TemporaryDirectory() as tmp:
        report=exercise(str(api.resolve()), str(cli.resolve()), Path(tmp))
    out.write_text(json.dumps(report,indent=2)+"\n")
