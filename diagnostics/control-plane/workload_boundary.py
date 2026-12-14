"""Check an external issuer's signed access tokens against the native record API."""
import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"scripts/security"))
from replica_revocation import request, server


def run(binary, store, tenant_admission):
    signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    outsider = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    admin, master = secrets.token_hex(24), secrets.token_bytes(32)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_RATE_LIMIT_BURST="1000")
    checks = []
    def call(method, path, token, payload=None, expected=200):
        code, obj = request(port, method, path, token, payload)
        assert code == expected, (method,path,code,expected)
        if code != 200:
            assert obj is None or (isinstance(obj, dict) and "plaintext" not in obj)
        checks.append((method, path, code))
        return obj
    issuer, audience = "https://issuer.example.test", "citadel:billing-api"
    def issue(sub, scope, *, signer_key=signer, header=None, **overrides):
        now = int(time.time())
        claims = dict(iss=issuer, aud=audience, sub=sub, client_id="billing-app", jti=secrets.token_hex(12),
                      iat=now, exp=now+120, scope=scope)
        claims.update(overrides)
        return jwt.encode(claims, signer_key, algorithm="RS256", headers=header or {"kid":"dec","typ":"at+jwt"})
    bindings = []
    with server(binary, store, env) as port:
        parent = None
        for kind in ("Root","Domain","KeyEncrypting","DataEncrypting"):
            body = dict(name=kind,key_type=kind)
            if parent:
                body["parent_id"] = parent
            parent = call("POST","/api/keys",admin,body,201)["key_id"]
            call("POST",f"/api/keys/{parent}/activate",admin,{})
            if kind == "Root": root = parent
            if kind == "Domain": domain = parent
        for sub, scope in (("publisher","record-write"),("consumer","record-read")):
            ident = call("POST","/api/auth/keys",admin,dict(name=sub,scopes=[scope],allowed_domains=[domain]),201)
            bindings.append(dict(sub=sub,client_id="billing-app",credential_id=ident["key_id"]))
        foreign = call("POST","/api/keys",admin,dict(name="other",key_type="Domain",parent_id=root),201)["key_id"]
        call("POST",f"/api/keys/{foreign}/activate",admin,{})
        other = call("POST","/api/auth/keys",admin,dict(name="other-reader",scopes=["record-read"],
                     allowed_domains=[foreign]),201)
        bindings.append(dict(sub="other-reader",client_id="billing-app",credential_id=other["key_id"]))
    authority = store / "independent-authority"
    authority.mkdir()
    shutil.copyfile(store / "api-keys.json", authority / "keys.json")
    env["CITADEL_API_KEYS_PATH"] = str(authority / "keys.json")
    modulus = signer.public_key().public_numbers().n
    conf = dict(issuer=issuer,audience=audience,kid="dec",rsa_exponent="AQAB",
                rsa_modulus=base64.urlsafe_b64encode(modulus.to_bytes(256,"big")).decode().rstrip("="),workloads=bindings)
    env["CITADEL_WORKLOAD_TRUST_JSON"] = json.dumps(conf)
    if tenant_admission:
        env["CITADEL_TENANT_ADMISSION_JSON"] = json.dumps([
            dict(tenant="billing", max_active=1, credentials=[b["credential_id"] for b in bindings[:2]]),
            dict(tenant="ops", max_active=2, credentials=[bindings[2]["credential_id"], "ck_bootstrap"])])
    encrypt = f"/api/v1/keys/{parent}/records/receipt/encrypt"
    decrypt = "/api/v1/records/receipt/decrypt"
    fields = dict(aad="billing",context="federated")
    invoice = "Paid " + secrets.token_hex(14)
    writer, reader = issue("publisher","record-write"), issue("consumer","record-read")
    with server(binary, store, env) as port:
        blob = call("POST",encrypt,writer,dict(fields,plaintext=invoice))
        read_body = dict(fields,blob=blob)
        assert call("POST",decrypt,reader,read_body)["plaintext"] == invoice
        inspection = f"/api/v2/kms/keys/{parent}/test-permissions"
        requested = {"permissions":["record-write","record-read","manage","read"]}
        for token, expected in ((reader,["record-read"]),(writer,["record-write"]),
                                (issue("consumer","record-read record-write"),["record-read"]),
                                (issue("other-reader","record-read"),[])):
            value=call("POST",inspection,token,requested)
            assert value==dict(permissions=expected,basis="current-credential-domain-resource-policy")
        for token in (issue("consumer","record-read",exp=int(time.time())-1),
                      issue("consumer","record-read",aud="wrong-audience"),
                      issue("consumer","record-read",signer_key=outsider)):
            call("POST",inspection,token,requested,401)
        checks.append(("control","JWT-permission-intersection-and-domain","PASS"))
        # Valid workload JWTs are intentionally not general management credentials.
        route = "/api/v2/kms/tenants"
        management=[]
        for kind, ident in (("tenants", domain), ("projects", "billing"), ("locations", "local"), ("key-rings", "invoices"), ("keys", parent)):
            collection = route if kind == "tenants" else route + "/" + kind
            call("POST",collection,admin,dict(id=ident),201)
            route=collection+"/"+ident
            management.append(route)
        for route in management:
            before=call("GET",route,admin)
            for signed in (reader, writer, issue("consumer","record-read manage read")):
                call("GET",route,signed,expected=401)
                call("PATCH",route,signed,dict(expected_revision=before["revision"],labels={"forbidden":"write"}),401)
            assert call("GET",route,admin)==before
        for signed in (reader, writer, issue("consumer","record-read manage read")):
            call("GET",f"/api/v2/kms/keys/{parent}/versions/1",signed,expected=401)
        assert call("POST",decrypt,reader,read_body)["plaintext"] == invoice
        checks.append(("control","JWT-management-routes-refused-metadata-and-record-preserved","PASS"))
        call("GET","/api/auth/keys",reader,expected=401)
        call("POST",decrypt,issue("other-reader","record-read"),read_body,400)
        if tenant_admission:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as held:
                payload = json.dumps(dict(fields, plaintext=invoice)).encode()
                headers = (f"POST {encrypt} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {writer}\r\n"
                           f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
                           "Expect: 100-continue\r\nConnection: close\r\n\r\n")
                held.sendall(headers.encode())
                with held.makefile("rb") as stream:
                    assert stream.readline().split()[1] == b"100" and stream.readline() == b"\r\n"
                    denied = call("POST",decrypt,reader,read_body,503)
                    assert denied["error"] == "tenant active request capacity exhausted"
                    call("GET","/api/auth/keys",admin)
                    held.sendall(payload)
                    assert stream.readline().split()[1] == b"200"
                    stream.read()
            assert call("POST",decrypt,reader,read_body)["plaintext"] == invoice
        offline = store / "authority-offline"
        authority.rename(offline)
        try:
            call("POST",decrypt,reader,read_body,503)
        finally:
            offline.rename(authority)
        assert call("POST",decrypt,reader,read_body)["plaintext"] == invoice
        for token in [issue("consumer","record-read",iss="https://other.example.test"),
                      issue("consumer","record-read",aud="other-api"), issue("unbound","record-read"),
                      issue("consumer","record-read",client_id="wrong"), issue("consumer","record-write"),
                      issue("publisher","record-read"), issue("consumer","record-read",exp=int(time.time())-1),
                      issue("consumer","record-read",iat=int(time.time())+30),
                      issue("consumer","record-read",nbf=int(time.time())+60),
                      issue("consumer","record-read",exp=int(time.time())+600),
                      issue("consumer","record-read",signer_key=outsider),
                      issue("consumer","record-read",header={"kid":"dec","typ":"JWT"}),
                      issue("consumer","record-read",header={"kid":"unknown","typ":"at+jwt"})]:
            call("POST",decrypt,token,read_body,401)
    def jwk(kid, private):
        n = private.public_key().public_numbers().n
        return dict(kty="RSA", kid=kid, alg="RS256", use="sig", e="AQAB",
                    n=base64.urlsafe_b64encode(n.to_bytes(256, "big")).decode().rstrip("="))
    replacement = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    replacement_reader = issue("consumer", "record-read", signer_key=replacement,
                               header={"kid":"jan", "typ":"at+jwt"})
    trusted = {k: conf[k] for k in ("issuer", "audience", "workloads")}
    old_jwk, new_jwk = jwk("dec", signer), jwk("jan", replacement)
    for label, invalid in (
        ("duplicate-id", dict(trusted, jwks={"keys":[old_jwk, dict(new_jwk, kid="dec")]})),
        ("duplicate-key", dict(trusted, jwks={"keys":[old_jwk, dict(old_jwk, kid="alias")]})),
        ("wrong-use", dict(trusted, jwks={"keys":[dict(new_jwk, use="enc")]})),
        ("mixed-config", dict(conf, jwks={"keys":[new_jwk]})),
        ("empty-key-set", dict(trusted, jwks={"keys":[]})),
    ):
        rejected = subprocess.run([binary], env=dict(env,CITADEL_DATA_DIR=str(store),CITADEL_PORT="0",
                                  CITADEL_WORKLOAD_TRUST_JSON=json.dumps(invalid)),
                                  capture_output=True, timeout=8)
        assert rejected.returncode != 0 and b"invalid workload trust" in rejected.stderr, label
        checks.append(("startup", label, "refused"))
    env["CITADEL_WORKLOAD_TRUST_JSON"] = json.dumps(dict(trusted, jwks={"keys":[old_jwk, new_jwk]}))
    with server(binary, store, env) as port:
        for token in (reader, replacement_reader):
            assert call("POST",decrypt,token,read_body)["plaintext"] == invoice
        mismatched = issue("consumer", "record-read", signer_key=signer, header={"kid":"jan","typ":"at+jwt"})
        call("POST",decrypt,mismatched,read_body,401)
    env["CITADEL_WORKLOAD_TRUST_JSON"] = json.dumps(dict(trusted, jwks={"keys":[new_jwk]}))
    with server(binary, store, env) as port:
        call("POST",decrypt,reader,read_body,401)
        assert call("POST",decrypt,replacement_reader,read_body)["plaintext"] == invoice
    replacement_writer = issue("publisher", "record-write", signer_key=replacement,
                               header={"kid":"jan", "typ":"at+jwt"})
    with server(binary, store, env) as port:
        assert call("POST",decrypt,replacement_reader,read_body)["plaintext"] == invoice
        call("DELETE","/api/auth/keys/"+bindings[1]["credential_id"],admin)
        call("POST",decrypt,replacement_reader,read_body,401)
        call("POST",inspection,replacement_reader,requested,401)
        call("POST",encrypt,replacement_writer,dict(fields,plaintext=invoice))
    with server(binary, store, env) as port:
        call("POST",decrypt,replacement_reader,read_body,401)
        call("POST",encrypt,writer,dict(fields,plaintext=invoice),401)
    print(json.dumps(dict(result="PASS", checks=len(checks), observations=checks,
                          api_sha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest()),indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api",type=Path)
    parser.add_argument("--tenant-admission", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        run(str(args.api.resolve()),Path(temp),args.tenant_admission)
