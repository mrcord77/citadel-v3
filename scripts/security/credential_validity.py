"""Verify conditional credentials, retained policy and optional workload token deadlines."""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from replica_revocation import server_process

def request(port, method, path, key, payload=None):
    query = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"},
        data=None if payload is None else json.dumps(payload).encode())
    try:
        response = urllib.request.urlopen(query, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read()
        try:
            value = json.loads(raw or b"null")
        except json.JSONDecodeError:
            value = {"rejection": raw.decode("utf-8")}
        return response.status, value


def run(api, cli, output, workloads):
    checks = []
    public_metadata_samples = []
    public_request_samples = []

    def check(label, condition):
        if not condition:
            raise AssertionError(label)
        checks.append(label)
        print("PASS", label, flush=True)

    def stamp(seconds):
        return datetime.fromtimestamp(seconds, timezone.utc).isoformat()

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        data, journal, checkpoint, mount = (root / name for name in ("data", "journal", "checkpoint", "credentials"))
        for directory in (data, journal, checkpoint, mount):
            directory.mkdir()
        master, admin = secrets.token_bytes(32), secrets.token_hex(24)
        env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
        env.update(CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(),
                   CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
                   CITADEL_REPLAY_STORE="file", CITADEL_RATE_LIMIT_BURST="10000",
                   CITADEL_REVOCATION_DIR=str(journal), CITADEL_CHECKPOINT_DIR=str(checkpoint))
        subprocess.run([cli, "backup", "init-revocations"], env=dict(env, CITADEL_DATA_DIR=str(data)),
                       check=True, stdout=subprocess.DEVNULL)
        with server_process(api, data, env):
            pass
        table = mount / "credentials.json"
        (data / "api-keys.json").rename(table)
        env["CITADEL_API_KEYS_PATH"] = str(table)

        def call(method, path, body=None, expected=200, token=admin):
            status, value = request(port, method, path, token, body)
            check(method + " " + path + " returns " + str(expected), status == expected)
            if expected >= 400:
                check("denied response carries no plaintext", value is None or isinstance(value, dict) and "plaintext" not in value)
            return value

        def credential(name, validity=None, scopes=None, expected=201):
            body = dict(name=name, scopes=scopes or ["record-read"], allowed_domains=[domain])
            if validity is not None:
                body["validity"] = validity
            result = call("POST", "/api/auth/keys", body, expected)
            if expected == 201:
                public_request_samples.append(body)
            return result

        def held_read(token, until, before_body=None, reason="expiry"):
            payload = json.dumps(read_body).encode()
            with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
                headers = (f"POST {decrypt} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n"
                           f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
                           "Expect: 100-continue\r\nConnection: close\r\n\r\n")
                connection.sendall(headers.encode())
                with connection.makefile("rb") as stream:
                    check("held request admitted before deadline", stream.readline().split()[1] == b"100" and stream.readline() == b"\r\n")
                    if before_body is not None:
                        before_body()
                    time.sleep(max(0, until + 0.1 - time.time()))
                    connection.sendall(payload)
                    status = stream.readline().split()[1]
                    response = stream.read()
                    check("held request is refused at record operation after " + reason, status == b"400")
                    check("expired held response contains no plaintext", b'"plaintext"' not in response and invoice.encode() not in response)

        with server_process(api, data, env) as (port, _):
            parent = None
            for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
                body = dict(name="condition-" + kind, key_type=kind)
                if parent:
                    body["parent_id"] = parent
                parent = call("POST", "/api/keys", body, 201)["key_id"]
                call("POST", f"/api/keys/{parent}/activate", {})
                if kind == "Domain":
                    domain = parent
            encrypt = f"/api/v1/keys/{parent}/records/invoice/encrypt"
            decrypt = "/api/v1/records/invoice/decrypt"
            fields = dict(aad="invoice", context="credential-window")
            invoice = "exact original invoice " + secrets.token_hex(12)
            blob = call("POST", encrypt, dict(fields, plaintext=invoice))
            read_body = dict(fields, blob=blob)
            legacy = credential("legacy")
            check("legacy unconditioned credential reads exact invoice", call("POST", decrypt, read_body, token=legacy["api_key"])["plaintext"] == invoice)
            now = time.time()
            for invalid, expected in (
                (dict(not_before=stamp(now + 50), expires_at=stamp(now + 10)), 400),
                (dict(expires_at=stamp(now - 1)), 400),
                (dict(expires_at=stamp(now + 60), unknown_condition=True), 422),
            ):
                credential("invalid", invalid, expected=expected)
            credential("privileged-condition", dict(expires_at=stamp(now + 60)), scopes=["manage"], expected=400)
            credential("admin-condition", dict(expires_at=stamp(now + 60)), scopes=["admin"], expected=400)
            starts = time.time() + 2
            future = credential("future", dict(not_before=stamp(starts), expires_at=stamp(starts + 60)))
            call("POST", decrypt, read_body, 401, future["api_key"])
            time.sleep(max(0, starts + 0.05 - time.time()))
            check("future credential opens at declared time", call("POST", decrypt, read_body, token=future["api_key"])["plaintext"] == invoice)
            open_reader = credential("long-condition", dict(expires_at=stamp(time.time() + 3600)))
            end = time.time() + 2
            short = credential("short-condition", dict(expires_at=stamp(end)))
            inventory = call("GET", "/api/auth/keys")
            visible = [item for item in inventory if item["id"] in (legacy["key_id"], open_reader["key_id"])]
            public_metadata_samples.extend(visible)
            check("legacy listing omits new condition fields", "validity" not in next(item for item in visible if item["id"] == legacy["key_id"]))
            check("conditional listing exposes accepted validity", "expires_at" in next(item for item in visible if item["id"] == open_reader["key_id"])["validity"])
            held_read(short["api_key"], end)
            call("POST", decrypt, read_body, 401, short["api_key"])
            check("long conditional credential remains usable", call("POST", decrypt, read_body, token=open_reader["api_key"])["plaintext"] == invoice)
            held_revoked = credential("revoked-during-body", dict(expires_at=stamp(time.time() + 3600)))
            held_read(held_revoked["api_key"], time.time() - 1,
                before_body=lambda: call("DELETE", "/api/auth/keys/" + held_revoked["key_id"]),
                reason="current credential revocation")
            temporary_offline = root / "held-credentials-offline"
            try:
                held_read(open_reader["api_key"], time.time() - 1,
                    before_body=lambda: mount.rename(temporary_offline), reason="credential authority outage")
            finally:
                if temporary_offline.exists():
                    temporary_offline.rename(mount)

            hidden = root / "offline-credentials"
            mount.rename(hidden)
            try:
                call("POST", decrypt, read_body, 503, open_reader["api_key"])
            finally:
                hidden.rename(mount)
            hidden_checkpoint = root / "offline-checkpoint"
            checkpoint.rename(hidden_checkpoint)
            try:
                call("POST", decrypt, read_body, 503, open_reader["api_key"])
            finally:
                hidden_checkpoint.rename(checkpoint)
            check("conditional identity recovers after authority return", call("POST", decrypt, read_body, token=open_reader["api_key"])["plaintext"] == invoice)
            if workloads:
                import jwt
                from cryptography.hazmat.primitives.asymmetric import rsa
                signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                workload_end = time.time() + 3
                bounded_binding = credential("bounded-workload", dict(expires_at=stamp(workload_end)))
                active_binding = credential("active-workload")
        with server_process(api, data, env) as (port, _):
            call("POST", decrypt, read_body, 401, short["api_key"])
            check("valid conditional identity survives restart", call("POST", decrypt, read_body, token=open_reader["api_key"])["plaintext"] == invoice)

        if workloads:
            issuer, audience = "https://issuer.example.test", "citadel:conditional-invoice"
            public = signer.public_key().public_numbers()
            env["CITADEL_WORKLOAD_TRUST_JSON"] = json.dumps(dict(issuer=issuer, audience=audience,
                kid="window", rsa_exponent="AQAB", rsa_modulus=base64.urlsafe_b64encode(public.n.to_bytes(256, "big")).decode().rstrip("="),
                workloads=[dict(sub="bounded", client_id="invoice", credential_id=bounded_binding["key_id"]),
                           dict(sub="active", client_id="invoice", credential_id=active_binding["key_id"])]))
            def token(subject, expires):
                return jwt.encode(dict(iss=issuer, aud=audience, sub=subject, client_id="invoice", jti=secrets.token_hex(12),
                    iat=int(time.time()), exp=expires, scope="record-read"), signer, algorithm="RS256", headers=dict(kid="window", typ="at+jwt"))
            with server_process(api, data, env) as (port, _):
                longer_token = token("bounded", int(time.time()) + 120)
                held_read(longer_token, workload_end)
                call("POST", decrypt, read_body, 401, longer_token)
                end = int(time.time()) + 3
                ending_token = token("active", end)
                held_read(ending_token, end)
                call("POST", decrypt, read_body, 401, ending_token)
                check("token expiry leaves underlying API credential active", call("POST", decrypt, read_body, token=active_binding["api_key"])["plaintext"] == invoice)
                check("fresh external token reads exact invoice", call("POST", decrypt, read_body, token=token("active", int(time.time()) + 120))["plaintext"] == invoice)
            stored = json.loads(table.read_text())
            underlying = next(key for key in stored["keys"] if key["id"] == active_binding["key_id"])
            check("external token expiry is absent from persisted binding", "validity" not in underlying)

        original_table = table.read_bytes()
        stripped = json.loads(original_table)
        conditioned = next(key for key in stripped["keys"] if key["id"] == open_reader["key_id"])
        del conditioned["validity"]
        table.write_text(json.dumps(stripped))
        with server_process(api, data, env) as (port, _):
            call("POST", decrypt, read_body, 401, open_reader["api_key"])
            check("stripped condition cannot weaken retained policy", call("POST", decrypt, read_body, token=legacy["api_key"])["plaintext"] == invoice)
        table.write_bytes(original_table)
        with server_process(api, data, env) as (port, _):
            check("restored exact conditional policy reads original invoice", call("POST", decrypt, read_body, token=open_reader["api_key"])["plaintext"] == invoice)
            call("DELETE", "/api/auth/keys/" + open_reader["key_id"])
            call("POST", decrypt, read_body, 401, open_reader["api_key"])
        table.write_bytes(original_table)
        with server_process(api, data, env) as (port, _):
            call("POST", decrypt, read_body, 401, open_reader["api_key"])
            check("permanent revocation outranks restored valid policy", call("POST", decrypt, read_body, token=legacy["api_key"])["plaintext"] == invoice)

    result = dict(result="PASS", checks=checks, workloads=workloads, public_metadata_samples=public_metadata_samples, public_request_samples=public_request_samples,
                  api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(), cli_sha256=hashlib.sha256(cli.read_bytes()).hexdigest(),
                  scope="One Linux host, wall-clock deadlines, actual held HTTP request bodies, independently retained checkpoint")
    if output:
        output.write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api", type=Path)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--workloads", action="store_true")
    args = parser.parse_args()
    run(args.api.resolve(), args.cli.resolve(), args.output, args.workloads)
