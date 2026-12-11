"""Verify immutable ring bindings against live native keys, history and authorization."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import datetime as dt
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

from replica_revocation import server
from resource_collections import request
sys.path.insert(0,str(Path(__file__).resolve().parents[2] / "examples"))
from ring_usage_report import report


def exercise(binary, root):
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_ENABLE_SCHEDULED_ROTATION="1", CITADEL_ENABLE_VERSION_DESTRUCTION="1", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_RATE_LIMIT_BURST="10000")
    checks = 0
    root.mkdir()
    for name, setting in (("withdrawals", "CITADEL_REVOCATION_DIR"), ("checkpoint", "CITADEL_CHECKPOINT_DIR")):
        directory = root.parent / name
        directory.mkdir()
        env[setting] = str(directory)
    subprocess.run([binary.with_name("citadel"), "backup", "init-revocations"],
                   env=dict(env, CITADEL_DATA_DIR=str(root)), check=True, stdout=subprocess.DEVNULL)

    def call(port, method, path, credential, payload=None, expected=200):
        nonlocal checks
        status, body = request(port, method, path, credential, payload)
        assert status == expected, (method, path, status, expected, body)
        checks += 1
        return body

    def key(port, kind, parent=None):
        body = {"name": "ring-keys-" + secrets.token_hex(4), "key_type": kind}
        if parent:
            body["parent_id"] = parent
        identity = call(port, "POST", "/api/keys", admin, body, 201)["key_id"]
        call(port, "POST", f"/api/keys/{identity}/activate", admin, {})
        return identity

    def safe_view(value):
        assert set(value) == {"name", "id", "tenant_id", "kind", "parent", "labels", "revision", "key"}
        assert set(value["key"]) == {"id", "name", "key_type", "state", "version", "usage_count", "created_at", "updated_at", "policy_id", "parent_id"}
        assert value["id"] == value["key"]["id"]
        assert value["kind"] == "keys"

    base = "/api/v2/kms/tenants"
    catalog = root / "resource-collections.json"
    with server(binary, root, env) as port:
        top = key(port, "Root")
        domains = [key(port, "Domain", top) for _ in range(2)]
        keks = [key(port, "KeyEncrypting", domain) for domain in domains]
        native = [key(port, "DataEncrypting", keks[0]) for _ in range(3)]
        foreign = key(port, "DataEncrypting", keks[1])
        callers = []
        for domain in domains:
            callers.append(call(port, "POST", "/api/auth/keys", admin, {
                "name": domain, "allowed_domains": [domain],
                "scopes": ["read", "manage", "record-read", "record-write"]
            }, 201))
        credential, other = [identity["api_key"] for identity in callers]
        reader = call(port, "POST", "/api/auth/keys", admin, {
            "name": "reader", "allowed_domains": [domains[0]], "scopes": ["read", "record-read"]
        }, 201)
        ring_paths = []
        for domain, token in zip(domains, (credential, other)):
            tenant = call(port, "POST", base, token, {"id": domain}, 201)
            project_path = base + "/" + domain + "/projects"
            call(port, "POST", project_path, token, {"id": "accounts"}, 201)
            location_path = project_path + "/accounts/locations"
            call(port, "POST", location_path, token, {"id": "us-central1"}, 201)
            rings = location_path + "/us-central1/key-rings"
            for ring in ("invoices", "archive"):
                call(port, "POST", rings, token, {"id": ring}, 201)
            ring_paths.append(rings)
            assert tenant["tenant_id"] == domain
        for name in ("mac-sign", "mac-verify"):
            ring = call(port, "POST", ring_paths[0], credential, {"id": name}, 201)
            path = ring_paths[0] + "/" + name
            assert call(port, "GET", path, reader["api_key"])["name"] == ring["name"]
            updated_ring = call(port, "PATCH", path, credential,
                                {"expected_revision": ring["revision"], "labels": {"owner": "finance"}})
            assert updated_ring["labels"] == {"owner": "finance"}
        first = ring_paths[0] + "/invoices/keys"
        second = ring_paths[0] + "/archive/keys"
        foreign_ring = ring_paths[1] + "/invoices/keys"
        assert json.loads(catalog.read_text())["schema_version"] == 1
        call(port, "POST", first, credential, {"id": foreign}, 403)
        call(port, "POST", first, admin, {"id": foreign}, 403)
        call(port, "POST", first, credential, {"id": domains[0]}, 400)
        call(port, "POST", first, credential, {"id": top}, 400)
        call(port, "POST", first, credential, {"id": "missing"}, 400)
        call(port, "POST", first, credential, {"id": "0" * 32}, 404)
        call(port, "POST", first, reader["api_key"], {"id": native[0]}, 403)
        before_binding = copy.deepcopy(json.loads(catalog.read_text()))
        bound = call(port, "POST", first, credential, {"id": native[0], "labels": {"owner": "finance"}}, 201)
        safe_view(bound)
        upgraded = json.loads(catalog.read_text())
        assert upgraded["schema_version"] == 2
        assert all(upgraded["resources"][name] == value for name, value in before_binding["resources"].items())
        assert bound["key"] == call(port, "GET", "/api/keys/" + native[0], credential)
        call(port, "POST", second, credential, {"id": native[0]}, 409)
        call(port, "POST", first, credential, {"id": native[0]}, 409)
        call(port, "POST", foreign_ring, credential, {"id": native[0]}, 403)
        call(port, "GET", first, other, expected=403)
        call(port, "GET", first + "/" + native[0], other, expected=403)
        call(port, "PATCH", first + "/" + native[0], other, {"expected_revision": 1, "labels": {}}, 403)
        call(port, "POST", first, credential, {"id": native[1]}, 201)
        with ThreadPoolExecutor(max_workers=2) as workers:
            outcomes = list(workers.map(lambda path: request(port, "POST", path, credential,
                {"id": native[2]}), (first, second)))
        assert sorted(code for code, _ in outcomes) == [201, 409], outcomes
        winning = next(body for code, body in outcomes if code == 201)
        safe_view(winning)
        assert sum(resource["kind"] == "keys" and resource["id"] == native[2]
                   for resource in json.loads(catalog.read_text())["resources"].values()) == 1
        paths = [first, second]
        seen = []
        for collection in paths:
            token = None
            while True:
                page = call(port, "GET", collection + "?page_size=1" + ("&page_token=" + token if token else ""), credential)
                assert len(page["resources"]) <= 1
                for resource in page["resources"]:
                    safe_view(resource)
                    seen.append(resource["id"])
                token = page["next_page_token"]
                if token is None:
                    break
        assert sorted(seen) == sorted(native), seen
        item = first + "/" + native[0]
        call(port, "PATCH", item, reader["api_key"], {"expected_revision": 1, "labels": {}}, 403)
        call(port, "PATCH", item, credential, {"expected_revision": 1, "labels": {}, "id": native[1]}, 422)
        with ThreadPoolExecutor(max_workers=2) as workers:
            outcomes = list(workers.map(lambda owner: request(port, "PATCH", item, credential,
                {"expected_revision": 1, "labels": {"owner": owner}}), ("finance", "review")))
        assert sorted(code for code, _ in outcomes) == [200, 409], outcomes
        updated = call(port, "GET", item, credential)
        safe_view(updated)
        assert updated["revision"] == 2 and updated["name"] == bound["name"]
        associated = {"aad": "invoice", "context": "ring-metadata"}
        message = "Exact ring-bound invoice — " + secrets.token_hex(16)
        encrypt_path = f"/api/v1/keys/{native[0]}/records/invoice/encrypt"
        record_path = "/api/v1/records/invoice/decrypt"
        old_blob = call(port, "POST", encrypt_path, credential, dict(associated, plaintext=message))
        call(port, "POST", "/api/keys/" + native[0] + "/rotate", credential, {})
        new_blob = call(port, "POST", encrypt_path, credential, dict(associated, plaintext=message + " revised"))
        assert new_blob["key_version"] == old_blob["key_version"] + 1
        refreshed = call(port, "GET", item, credential)
        assert refreshed["revision"] == 2 and refreshed["labels"] == updated["labels"]
        assert refreshed["key"]["version"] == new_blob["key_version"]
        for blob, expected in ((old_blob, message), (new_blob, message + " revised")):
            assert call(port, "POST", record_path, reader["api_key"], dict(associated, blob=blob))["plaintext"] == expected
        kms = "/api/v2/kms/keys/" + native[0]
        state_url = kms + "/versions/" + str(old_blob["key_version"]) + "/state"
        revision = call(port, "GET", kms + "/primary", credential)["primary_revision"]
        stopped = call(port, "POST", state_url, credential, {"disabled": True, "expected_revision": revision})
        assert stopped["disabled"] is True
        call(port, "POST", kms + "/rotate", credential, {"expected_revision": revision}, 409)
        assert call(port, "GET", kms + "/primary", credential)["primary_revision"] == stopped["primary_revision"]
        print("PASS key-domain binding, single-ring concurrency, metadata CAS, bounded pages and safe native metadata", flush=True)
    with server(binary, root, env) as port:
        status, body = request(port, "POST", record_path, reader["api_key"], dict(associated, blob=old_blob))
        assert 400 <= status < 500 and "plaintext" not in body, status
        checks += 1
        assert call(port, "POST", record_path, reader["api_key"], dict(associated, blob=new_blob))["plaintext"] == message + " revised"
        restored = call(port, "POST", state_url, credential, {"disabled": False, "expected_revision": stopped["primary_revision"]})
        assert restored["disabled"] is False
        reopened = call(port, "GET", item, credential)
        assert reopened["name"] == updated["name"] and reopened["labels"] == updated["labels"] and reopened["revision"] == 2
        assert reopened["key"]["version"] == new_blob["key_version"]
        for blob, expected in ((old_blob, message), (new_blob, message + " revised")):
            assert call(port, "POST", record_path, reader["api_key"], dict(associated, blob=blob))["plaintext"] == expected
        def inventory_read(path):
            return call(port, "GET", path, reader["api_key"])
        summaries = [report(inventory_read, ring, 0, page_size=1) for ring in (first,second)]
        entries = {row["key_id"]: row for summary in summaries for row in summary["keys"]}
        assert set(entries) == set(native)
        live_meta = call(port, "GET", "/api/keys/" + native[0], reader["api_key"])
        assert entries[native[0]]["usage_count"] == live_meta["usage_count"]
        assert entries[native[0]]["primary_version"] == new_blob["key_version"]
        assert all("rotation-age-threshold" in row["alerts"] for row in entries.values())
        current_state = kms + "/versions/" + str(new_blob["key_version"]) + "/state"
        current_rev = call(port, "GET", kms + "/primary", credential)["primary_revision"]
        disabled = call(port, "POST", current_state, credential, {"disabled": True, "expected_revision": current_rev})
        warning = next(row for row in report(inventory_read, first, 90)["keys"] if row["key_id"] == native[0])
        assert warning["alerts"] == ["primary-disabled"]
        call(port, "POST", current_state, credential, {"disabled": False, "expected_revision": disabled["primary_revision"]})
        status, denied = request(port, "GET", foreign_ring + "?page_size=1", reader["api_key"])
        assert status == 403 and "resources" not in denied
        print("PASS scoped inventory, threshold crossing, disabled primary alert and foreign ring denial", flush=True)
        observation = dt.datetime.now(dt.timezone.utc)
        deadline = observation + dt.timedelta(hours=1)
        revision = call(port, "GET", kms + "/primary", credential)["primary_revision"]
        job = call(port, "POST", kms + "/rotation-schedule", credential, {
            "operation_id": "ring-monitor", "expected_revision": revision, "rotate_at": deadline.isoformat(),
        })["schedule"]
        def scheduled_summary(at):
            rows = report(inventory_read, first, 90, now=at, include_rotation_schedules=True)["keys"]
            return next(row for row in rows if row["key_id"] == native[0])
        before = scheduled_summary(observation)
        assert before["rotation_schedule"]["status"] == "pending" and "rotation-due" not in before["alerts"]
        assert "rotation-due" in scheduled_summary(deadline)["alerts"]
        call(port, "POST", kms + "/rotation-schedule/cancel", credential, {
            "operation_id": "ring-monitor", "scheduled_revision": job["scheduled_revision"],
        })
        cancelled = scheduled_summary(deadline)
        assert cancelled["rotation_schedule"]["status"] == "cancelled" and "rotation-due" not in cancelled["alerts"]
        short_lived_issuer = call(port, "POST", "/api/auth/keys", admin, {
            "name": "scheduled-maintenance", "allowed_domains": [domains[0]], "scopes": ["manage"],
        }, 201)
        real_deadline = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=3)
        revision = call(port, "GET", kms + "/primary", credential)["primary_revision"]
        call(port, "POST", kms + "/rotation-schedule", short_lived_issuer["api_key"], {
            "operation_id": "issuer-withdrawn", "expected_revision": revision, "rotate_at": real_deadline.isoformat(),
        })
        call(port, "DELETE", "/api/auth/keys/" + short_lived_issuer["key_id"], admin)
        timeout = time.monotonic() + 15
        while time.monotonic() < timeout:
            current = scheduled_summary(dt.datetime.now(dt.timezone.utc))
            if current["rotation_schedule"]["status"] == "blocked":
                break
            time.sleep(.25)
        assert "rotation-blocked" in current["alerts"] and "rotation-due" not in current["alerts"]
        assert current["primary_version"] == new_blob["key_version"]
        print("PASS withdrawn scheduler credential triggers a real blocked-rotation alert; original primary preserved", flush=True)
        assert "rotation_schedule" not in entries[native[0]]
        assert "versions" not in entries[native[0]]
        def history(at):
            summary = report(inventory_read, first, 90, page_size=1, now=at, include_version_lifecycle=True)
            return next(row["versions"] for row in summary["keys"] if row["key_id"] == native[0])
        original = history(observation)
        assert [(v["version"],v["current"],v["destruction"]) for v in original] == [(1,False,None),(2,True,None)]
        endpoint = kms + "/versions/1/destruction"
        destroy_at = observation + dt.timedelta(days=2)
        revision = call(port, "GET", kms + "/primary", credential)["primary_revision"]
        job = call(port, "POST", endpoint, credential, {
            "action":"schedule", "operation_id":"monitor-history", "expected_revision":revision,
            "destroy_at":destroy_at.isoformat(), "retention_clearance_id":"monitor-clearance",
        })["destruction"]
        assert history(observation)[0]["alerts"] == ["destruction-awaiting-approval"]
        command = {"operation_id":"monitor-history", "scheduled_revision":job["scheduled_revision"]}
        call(port, "POST", endpoint, admin, dict(command, action="approve", retention_clearance_id="monitor-clearance",
                                                 retained_dependencies_cleared=True))
        early, primary = history(observation)
        assert early["disabled"] and early["destruction"]["status"] == "approved" and not early["alerts"]
        assert primary == original[1]
        assert history(destroy_at)[0]["alerts"] == ["destruction-due"]
        denied_status, body = request(port, "POST", record_path, reader["api_key"], dict(associated, blob=old_blob))
        assert 400 <= denied_status < 500 and "plaintext" not in body
        assert call(port, "POST", record_path, reader["api_key"], dict(associated, blob=new_blob))["plaintext"] == message+" revised"
        call(port, "POST", endpoint, credential, dict(command,action="restore"))
        restored_version = history(destroy_at)[0]
        assert restored_version["disabled"] and restored_version["destruction"]["status"]=="restored" and not restored_version["alerts"]
        revision = call(port,"GET",kms+"/primary",credential)["primary_revision"]
        call(port,"POST",state_url,credential,{"disabled":False,"expected_revision":revision})
        assert call(port, "POST", record_path, reader["api_key"], dict(associated, blob=old_blob))["plaintext"] == message
        print("PASS paginated version monitoring: distinct approval, historical denial, unaffected sibling, due observation, restore and exact invoice", flush=True)
        print("PASS optional rotation reporting: real pending and cancelled jobs, injected observation at deadline", flush=True)
        print("PASS stale rotation denied; disabled version stayed unavailable across restart; re-enabled invoice recovered exactly", flush=True)
        call(port, "POST", second, credential, {"id": native[0]}, 409)
        call(port, "DELETE", "/api/auth/keys/" + callers[0]["key_id"], admin)
        call(port, "GET", item, credential, expected=401)
        call(port, "PATCH", item, credential, {"expected_revision": 2, "labels": {}}, 401)
        assert call(port, "GET", item, reader["api_key"])["labels"] == updated["labels"]
        print("PASS restart preserves bindings, both ciphertext versions and revoked-caller denial", flush=True)
    good = json.loads(catalog.read_text())
    bad = copy.deepcopy(good)
    bad["schema_version"] = 1
    duplicate = copy.deepcopy(good)
    alias = copy.deepcopy(good["resources"][bound["name"]])
    alias["parent"] = second.removeprefix("/api/v2/kms/").removesuffix("/keys")
    alias["name"] = alias["parent"] + "/keys/" + native[0]
    duplicate["resources"][alias["name"]] = alias
    for invalid in (bad, duplicate):
        catalog.write_text(json.dumps(invalid))
        proc = subprocess.run([binary], env=dict(env, CITADEL_DATA_DIR=str(root), CITADEL_PORT="0"),
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        assert proc.returncode != 0 and json.loads(catalog.read_text()) == invalid
    catalog.write_text(json.dumps(good))
    with (root / "resource-collections.lock").open("r+") as lease:
        fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        proc = subprocess.run([binary], env=dict(env, CITADEL_DATA_DIR=str(root), CITADEL_PORT="0"),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
        assert proc.returncode != 0 and b"resource catalog already has a writer" in proc.stdout
    with server(binary, root, env) as port:
        assert call(port, "GET", item, reader["api_key"])["name"] == updated["name"]
    print("PASS external catalog lease prevents competing writer; release permits normal restart", flush=True)
    print(f"PASS version-1 upgrade and refusal of downgraded or duplicate-key catalogs; {checks} HTTP status checks", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        exercise(args.binary.resolve(), Path(directory) / "data")
