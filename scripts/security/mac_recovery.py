"""Functional HMAC purpose rehearsal using disposable native HTTP keys."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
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

from general_key_creation import request as creation_request, send_without_read
from replica_revocation import request, server, server_process


def interrupted_creation(api, directory, env, credential, body):
    operation = "mac-interruption"
    audit = directory / "citadel-audit.jsonl"
    saved = directory / "pre-cut-audit.jsonl"
    catalog = directory / "resource-collections.json"
    before = set(json.loads(catalog.read_bytes())["creations"])
    with server_process(api, directory, env) as (port, process):
        assert creation_request(port,"GET","/api/v2/kms/key-creation-operations/mac-fixture",credential)[0] == 200
        audit.rename(saved)
        try:
            os.mkfifo(audit, 0o600)
            with send_without_read(port, credential, body, operation):
                deadline = time.monotonic()+20
                while time.monotonic()<deadline and process.poll() is None:
                    entries = json.loads(catalog.read_bytes())["creations"]
                    added = entries.keys()-before
                    if added:
                        assert len(added)==1
                        entry = entries[added.pop()]
                        key_id = entry["key_id"]
                        material = directory/"keys"/(key_id+".json")
                        if material.is_file():
                            assert not entry["ready"]
                            original = json.loads(material.read_bytes())["versions"]
                            process.kill()
                            process.wait(timeout=10)
                            break
                    time.sleep(.01)
                else:
                    raise AssertionError("missed persisted-material interruption")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
            if audit.is_fifo():
                audit.unlink()
            saved.rename(audit)
    with server(api, directory, env) as port:
        status = creation_request(port,"GET","/api/v2/kms/key-creation-operations/"+operation,credential)
        assert status[0]==200 and status[1]["status"]=="reserved" and status[1]["result"] is None
        assert creation_request(port,"POST","/api/keys",credential,body,operation)==(201,{"key_id":key_id})
        assert original == json.loads(material.read_bytes())["versions"]


def exercise(api, root, algorithm, cli=None):
    tag_bytes = {"hmac-sha224": 28, "hmac-sha256": 32, "hmac-sha384": 48, "hmac-sha512": 64}[algorithm]
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_ENABLE_VERSION_DESTRUCTION="1",
               CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="10000",
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
    checks = []
    samples = {}

    def call(method, path, token=admin, data=None, status=200):
        code, body = request(port, method, path, token, data)
        if code != status:
            raise RuntimeError(f"{method} {path}: {code}, expected {status}: {body}")
        checks.append(f"{method} {path}: {code}")
        return body

    def key(kind, parent=None):
        data = {"name": "mac-rehearsal", "key_type": kind}
        if kind == "Mac":
            data["algorithm"] = algorithm
        if parent:
            data["parent_id"] = parent
        kid = call("POST", "/api/keys", data=data, status=201)["key_id"]
        call("POST", f"/api/keys/{kid}/activate", data={})
        return kid

    def identity(scope, domain):
        return call("POST", "/api/auth/keys", data={"name": "mac-role", "scopes": [scope],
                    "allowed_domains": [domain]}, status=201)["api_key"]

    def sign(message, token=None):
        body = call("POST", base + "/mac-sign", signer if token is None else token,
                    {"payload_hex": message.hex()})
        assert set(body) == {"key_id", "key_version", "algorithm", "mac_hex"}
        assert body["key_id"] == kid and body["algorithm"] == algorithm
        assert len(bytes.fromhex(body["mac_hex"])) == tag_bytes
        return body

    def verify(message, signed, valid=True):
        body = call("POST", base + "/mac-verify", verifier,
                    {"payload_hex": message.hex(), "key_version": signed["key_version"], "mac_hex": signed["mac_hex"]})
        assert body == {"key_id": kid, "key_version": signed["key_version"],
                        "algorithm": algorithm, "valid": valid}
        return body

    directory = root / "store"
    if cli:
        root.mkdir(exist_ok=True)
        for field,name in [("CITADEL_REVOCATION_DIR","journal"),("CITADEL_CHECKPOINT_DIR","checkpoint")]:
            (root/name).mkdir(mode=0o700)
            env[field]=str(root/name)
        subprocess.run([cli,"backup","init-revocations"],env=dict(env,CITADEL_DATA_DIR=str(directory)),check=True)
        with server(api,directory,env):
            pass
        (directory/"api-keys.json").rename(root/"credentials.json")
        env["CITADEL_API_KEYS_PATH"]=str(root/"credentials.json")
    message = b"invoice 28; amount 783.41; recipient 9872"
    with server(api, directory, env) as port:
        domain = key("Domain", key("Root"))
        other = key("Domain", key("Root"))
        kek = key("KeyEncrypting", domain)
        call("POST", "/api/keys", data={"name": "wrong-purpose", "key_type": "DataEncrypting",
             "parent_id": kek, "algorithm": algorithm}, status=400)
        if cli:
            credential = identity("manage", domain)
            body = {"name":"resumable-mac", "parent_id":kek, "key_type":"Mac", "algorithm":algorithm}
            def provision(payload):
                return creation_request(port,"POST","/api/keys",credential,payload,"mac-fixture")
            count = len(list((directory/"keys").glob("*.json")))
            with ThreadPoolExecutor(max_workers=8) as pool:
                responses = list(pool.map(provision,[body]*8))
            assert all(code==201 and result==responses[0][1] for code,result in responses)
            kid=responses[0][1]["key_id"]
            assert len(list((directory/"keys").glob("*.json")))==count+1
            assert provision(dict(body,algorithm="hmac-sha384" if algorithm=="hmac-sha256" else "hmac-sha256"))[0]==409
            if algorithm=="hmac-sha256":
                assert provision({k:v for k,v in body.items() if k!="algorithm"})==(201,{"key_id":kid})
            assert provision(dict(body,record_suite="x25519-mlkem768"))[0]==400
            call("POST",f"/api/keys/{kid}/activate",data={})
            checks.append("Eight concurrent creations returned one persisted MAC identity. Conflicting inputs refused.")
        else:
            kid = key("Mac", kek)
        dek = key("DataEncrypting", kek)
        signing = key("Signing", kek)
        base = f"/api/v2/kms/keys/{kid}"
        signer, verifier = identity("mac-sign", domain), identity("mac-verify", domain)
        one = sign(message)
        samples["tag"] = one
        assert sign(message) == one
        samples["verification"] = verify(message, one)
        verify(message + b"0", one, False)
        bad = dict(one, mac_hex="00" * tag_bytes)
        verify(message, bad, False)
        verify(message, dict(one, mac_hex="00" * (48 if tag_bytes == 32 else 32)), False)
        assert sign(b"")["mac_hex"] != one["mac_hex"]
        for role in ("read", "sign", "data-encrypt", "encrypt", "mac-verify"):
            call("POST", base + "/mac-sign", identity(role, domain), {"payload_hex": message.hex()}, 403)
        call("POST", base + "/mac-verify", signer,
             {"payload_hex": message.hex(), "key_version": 1, "mac_hex": one["mac_hex"]}, 403)
        cross = call("POST", base + "/mac-sign", identity("mac-sign", other), {"payload_hex": message.hex()}, 404)
        missing = call("POST", "/api/v2/kms/keys/" + "0" * 32 + "/mac-sign", signer,
                       {"payload_hex": message.hex()}, 404)
        assert cross == missing == {"error": "MAC key unavailable"}
        for wrong in (dek, signing):
            assert call("POST", f"/api/v2/kms/keys/{wrong}/mac-sign", signer,
                        {"payload_hex": message.hex()}, 404) == missing
        call("GET", base + "/versions/1/public-key", identity("read", domain), status=404)
        call("POST", f"/api/keys/{kid}/sign", data={"payload_hex": message.hex()}, status=400)
        call("POST", f"/api/keys/{kid}/encrypt", data={"plaintext": "invoice", "aad": "billing", "context": "test"}, status=400)
        for invalid in ({"payload_hex": "z"}, {"payload_hex": message.hex(), "algorithm": "sha1"}):
            call("POST", base + "/mac-sign", signer, invalid, 400)
        for tag, version in (("00", 1), (one["mac_hex"], 0)):
            call("POST", base + "/mac-verify", verifier,
                 {"payload_hex": message.hex(), "key_version": version, "mac_hex": tag}, 400)
        largest = bytes(range(256)) * 2048
        boundary_tag = sign(largest)
        verify(largest, boundary_tag)
        verify(largest[:-1] + b"\x00", boundary_tag, False)
        call("POST", base + "/mac-sign", signer, {"payload_hex": (largest + b"\x00").hex()}, 413)
        with ThreadPoolExecutor(max_workers=8) as pool:
            assert all(value == one for value in pool.map(sign, [message] * 20))
        call("POST", base + "/rotate", data={"expected_revision": 0})
        two = sign(message)
        assert two["key_version"] == 2 and two["mac_hex"] != one["mac_hex"]
        call("POST", base + "/versions/1/destruction", data={"action": "schedule", "operation_id": "mac-unsupported",
             "expected_revision": 1, "destroy_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
             "retention_clearance_id": "mac-retention"}, status=409)
        verify(message, one)
        verify(message, two)
        verify(message, dict(one, key_version=2), False)
        assert call("GET", base + "/versions/2")["inventory"] == {"purpose": "mac", "algorithm": algorithm}
        metadata = json.loads((directory / "keys" / f"{kid}.json").read_text())
        assert all(v["public_key_hex"] == "" and v["secret_key_hex"].startswith("ckw:") and v["mac_algorithm"] == algorithm
                   and v["wrapping_key_id"] == kek for v in metadata["versions"])
        checks.append("Every generated MAC version has empty public bytes and KEK-wrapped secret material")
        parent = directory / "keys" / f"{kek}.json"
        offline = root / "unavailable-parent"
        parent.rename(offline)
        try:
            call("POST", base + "/mac-sign", admin, {"payload_hex": message.hex()}, 503)
        finally:
            offline.rename(parent)
        assert sign(message) == two
    if cli:
        interrupted_creation(api,directory,env,credential,dict(body,name="interrupted MAC"))
        checks.append("Hard stop after native material persistence; resumed with identical wrapped bytes and key ID.")
        archive=root/"native.ctdlbak"
        restored=root/"restored"
        for store,cmd in [(directory,"create-native"),(restored,"restore-native")]:
            subprocess.run([cli,"backup",cmd,str(archive)],env=dict(env,CITADEL_DATA_DIR=str(store)),check=True)
        directory=restored
    with server(api, directory, env) as port:
        if cli:
            assert provision(body)==(201,{"key_id":kid})
            assert call("GET","/api/v2/kms/key-creation-operations/mac-fixture",credential)["result"]=={"key_id":kid}
            checks.append("Native restore retained the completed operation and the same rotated MAC identity.")
        assert sign(message) == two
        verify(message, one)
        verify(message, two)
        call("POST", base + "/versions/1/state", data={"disabled": True, "expected_revision": 1})
        call("POST", base + "/mac-verify", verifier,
             {"payload_hex": message.hex(), "key_version": 1, "mac_hex": one["mac_hex"]}, 404)
        verify(message, two)
        call("POST", base + "/versions/1/state", data={"disabled": False, "expected_revision": 2})
        verify(message, one)
        call("POST", f"/api/keys/{kid}/revoke", data={"reason": "MAC lifecycle rehearsal"})
        call("POST", base + "/mac-sign", signer, {"payload_hex": message.hex()}, 404)
        call("POST", base + "/mac-verify", verifier,
             {"payload_hex": message.hex(), "key_version": 1, "mac_hex": one["mac_hex"]}, 404)
        if cli:
            assert provision(body)[0]==409
            checks.append("Retry after revocation refused to return or regenerate the reserved MAC key.")
    return {"result": "PASS", "algorithm": algorithm, "checks": checks, "samples": samples,
            "scope": "One Linux software keystore. Native KAT test covers RFC 4231 vectors separately.",
            "api_sha256": hashlib.sha256(Path(api).read_bytes()).hexdigest()}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="citadel-mac-") as directory:
        results = [exercise(str(Path(sys.argv[1]).resolve()), Path(directory) / algorithm, algorithm, str(Path(sys.argv[3]).resolve()) if len(sys.argv)>3 else None)
                   for algorithm in ("hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512")]
    receipt = {"result": "PASS", "algorithms": results,
               "checks": [result["algorithm"] + " " + check for result in results for check in result["checks"]]}
    text = json.dumps(receipt, indent=2)
    print(text)
    if len(sys.argv) > 2:
        Path(sys.argv[2]).write_text(text + "\n")
