"""Exercise the README's stored-record example against the local development service."""
import argparse
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import tempfile

from replica_revocation import request, server


def demonstrate(port, admin):
    record_id = "invoice-" + secrets.token_hex(8)
    message = "Invoice paid in full — " + record_id

    def call(method, path, credential, payload=None, expected=200):
        status, body = request(port, method, path, credential, payload)
        if status != expected:
            raise RuntimeError(f"{method} {path} returned {status}, expected {expected}")
        return body

    parent = None
    for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
        spec = {"name": f"{kind}-{record_id}", "key_type": kind}
        if parent is not None:
            spec["parent_id"] = parent
        parent = call("POST", "/api/keys", admin, spec, 201)["key_id"]
        call("POST", f"/api/keys/{parent}/activate", admin, {})
        if kind == "Domain":
            domain = parent

    def credential(scope, label):
        return call("POST", "/api/auth/keys", admin, {
            "name": f"{label}-{record_id}", "allowed_domains": [domain], "scopes": [scope]
        }, 201)

    writer = credential("record-write", "writer")
    reader = credential("record-read", "reader")
    other_reader = credential("record-read", "other-reader")
    associated = {"aad": "invoice", "context": "accounts"}
    blob = call("POST", f"/api/v1/keys/{parent}/records/{record_id}/encrypt",
                writer["api_key"], dict(associated, plaintext=message))
    path = f"/api/v1/records/{record_id}/decrypt"
    payload = dict(associated, blob=blob)

    def verify_read(identity):
        recovered = call("POST", path, identity["api_key"], payload)
        if recovered.get("plaintext") != message:
            raise RuntimeError("The recovered invoice differs from the original.")

    verify_read(reader)
    print("Authorized reader recovered the exact invoice.")
    call("DELETE", "/api/auth/keys/" + reader["key_id"], admin)
    denial = call("POST", path, reader["api_key"], payload, 401)
    if not isinstance(denial, dict) or "plaintext" in denial or message in str(denial):
        raise RuntimeError("Unexpected revoked-reader response.")
    print("Revoked reader received HTTP 401 and no invoice.")
    verify_read(other_reader)
    print("A second authorized reader recovered the same invoice after revocation.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="start a disposable encrypted-file service with this API executable")
    args = parser.parse_args()
    if args.binary is None:
        demonstrate(8443, "dev-secret")
    else:
        master, admin = secrets.token_bytes(32), secrets.token_hex(24)
        env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
        env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
                   CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
        with tempfile.TemporaryDirectory() as directory, server(args.binary.resolve(), Path(directory), env) as port:
            demonstrate(port, admin)
