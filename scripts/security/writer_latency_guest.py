"""Guest commands for repeated credential revocation during invoice traffic.

Credential tokens stay in the private shared fixture. Timers surround only the
HTTP request after fixture, payload and bearer-token preparation has completed.
"""
import base64
import hashlib
import json
import os
import socket
import sys
import time
import urllib.error

import distributed_credential_guest as guest
from replica_revocation import request


def target_manifest():
    return guest.SHARED / "fixture/writer-targets.json"


def prepare_targets(count):
    if type(count) is not int or count < 1:
        raise ValueError("count must be a positive integer")
    path = target_manifest()
    if path.exists():
        raise ValueError("writer targets already exist; use a fresh fixture")
    fixture = json.loads((guest.SHARED / "fixture/state.json").read_bytes())
    manifest = {"count": count, "complete": False, "credentials": []}
    guest.private_json(path, manifest)
    for index in range(count):
        alias = f"writer-target-{index:04d}"
        created = guest.create(alias, ["record-read"], [fixture["domain"]])
        if created["status"] != 201:
            raise ValueError(f"target creation failed at index {index}, HTTP {created['status']}")
        key_id = created["body"]["key_id"]
        if any(row["key_id"] == key_id for row in manifest["credentials"]):
            raise ValueError("target creation returned a duplicate credential ID")
        manifest["credentials"].append({"index": index, "alias": alias, "key_id": key_id})
        guest.private_json(path, manifest)
    manifest["complete"] = True
    guest.private_json(path, manifest)
    return manifest


def target(index):
    manifest = json.loads(target_manifest().read_bytes())
    if not manifest["complete"] or len(manifest["credentials"]) != manifest["count"]:
        raise ValueError("writer targets were not completely provisioned")
    if type(index) is not int or not 0 <= index < manifest["count"]:
        raise ValueError("target index is outside the prepared fixture")
    result = manifest["credentials"][index]
    if result["index"] != index or result["alias"] != f"writer-target-{index:04d}":
        raise ValueError("target manifest identity mismatch")
    return result


def timed_call(method, path, alias, body=None):
    bearer = guest.token(alias)
    started = time.monotonic_ns()
    transport_error = None
    try:
        status, result = request(guest.PORT, method, path, bearer, body)
    except (TimeoutError, socket.timeout) as error:
        status, result = 0, None
        transport_error = type(error).__name__
    except urllib.error.URLError as error:
        status, result = 0, None
        transport_error = type(error.reason).__name__
    ended = time.monotonic_ns()
    timing = {"status": status, "start_monotonic_ns": started,
              "end_monotonic_ns": ended, "elapsed_ms": (ended - started) / 1e6,
              "transport_error": transport_error}
    return timing, result


def read_invoice(alias, record_index, identity):
    fixture = json.loads((guest.SHARED / "fixture/state.json").read_bytes())
    record_index %= len(fixture["records"])
    plaintext = fixture["plaintext"][record_index]
    body = {"blob": fixture["records"][record_index], "aad": "billing", "context": "a5"}
    timing, result = timed_call("POST", "/api/v1/records/invoice/decrypt", alias, body)
    returned = result.get("plaintext") if isinstance(result, dict) else None
    return dict(identity, **timing, record_index=record_index,
                exact=timing["status"] == 200 and result == {"plaintext": plaintext},
                plaintext_returned=isinstance(result, dict) and "plaintext" in result,
                expected_plaintext_sha256=hashlib.sha256(plaintext.encode()).hexdigest(),
                plaintext_sha256=hashlib.sha256(returned.encode()).hexdigest()
                if isinstance(returned, str) else None)


def execute(command):
    action = command["action"]
    if action == "writer-prepare":
        return prepare_targets(command["count"])
    if action in ("writer-prevalidate", "writer-probe"):
        identity = target(command["index"])
        return read_invoice(identity["alias"], identity["index"], identity)
    if action == "writer-revoke":
        identity = target(command["index"])
        timing, result = timed_call("DELETE", "/api/auth/keys/" + identity["key_id"], "admin")
        expected = {"status": "revoked", "key_id": identity["key_id"]}
        return dict(identity, **timing,
                    acknowledged=timing["status"] == 200 and result == expected,
                    response_status=result.get("status") if isinstance(result, dict) else None,
                    response_key_id=result.get("key_id") if isinstance(result, dict) else None)
    if action == "writer-survivor":
        return read_invoice("reader", command.get("record_index", 0), {"alias": "reader"})
    return guest.execute(command)


if __name__ == "__main__":
    os.umask(0o077)
    command = json.loads(base64.b64decode(sys.argv[1], validate=True))
    try:
        result = execute(command)
    except Exception as error:
        print("W1_RESULT " + json.dumps({"ok": False, "error_type": type(error).__name__}), flush=True)
        raise
    print("W1_RESULT " + json.dumps({"ok": True, "result": result}), flush=True)
