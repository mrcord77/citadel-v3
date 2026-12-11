"""Run upstream Tink's envelope primitive against a real native Citadel API."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
from urllib.error import HTTPError

from tink import TinkError
from replica_revocation import request, server
sys.path.insert(0,str(Path(__file__).resolve().parents[2] / "examples"))
from managed_objects import http_client
from tink_envelope import envelope


def run(api, store, go=None):
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k:v for k,v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production",CITADEL_REPLAY_STORE="file",CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master,admin.encode(),hashlib.sha256).hexdigest())
    aad = b"billing/object-generation/2"
    content = secrets.token_bytes(3 * 1024 * 1024)
    wrap_lengths = []
    def app(token, name="billing/2026/receipt"):
        call = http_client(f"http://127.0.0.1:{port}",token,loopback_test=True)
        def post(path, data):
            if "plaintext" in data:
                wrap_lengths.append(len(data["plaintext"]))
                assert 0 < wrap_lengths[-1] < 1024
            return call(path,data)
        return envelope(post,dek,name)
    def denied(action):
        try:
            action()
        except (HTTPError,TinkError):
            return
        raise AssertionError("unexpected plaintext recovery")
    def control(method,path,payload=None,status=200):
        code, body = request(port,method,path,admin,payload)
        assert code == status, (method,path,code)
        return body
    with server(api,store,env) as port:
        parent = None
        for kind in ("Root","Domain","KeyEncrypting","DataEncrypting"):
            spec = dict(name=kind,key_type=kind)
            if parent: spec["parent_id"]=parent
            parent = control("POST","/api/keys",spec,201)["key_id"]
            control("POST",f"/api/keys/{parent}/activate",{})
            if kind == "Domain": domain = parent
        dek = parent
        def identity(role):
            return control("POST","/api/auth/keys",dict(name=secrets.token_hex(6),scopes=[role],
                           allowed_domains=[domain]),201)
        reader, writer, survivor = identity("record-read"),identity("record-write"),identity("record-read")
        old = app(writer["api_key"]).encrypt(content,aad)
        assert app(reader["api_key"]).decrypt(old,aad) == content
        denied(lambda: app(reader["api_key"]).decrypt(old,b"other"))
        denied(lambda: app(reader["api_key"],"different-object").decrypt(old,aad))
        denied(lambda: app(reader["api_key"]).decrypt(old[:-1]+bytes([old[-1]^1]),aad))
        control("POST",f"/api/keys/{dek}/rotate",{})
        new = app(writer["api_key"]).encrypt(content,aad)
        assert old != new
        if go:
            from tink_go_tls import client
            with client(go,port,dek) as run_go:
                assert run_go("decrypt",reader["api_key"],old,aad) == content
                run_go("decrypt",reader["api_key"],old,aad,trusted=False,expected=False)
                generated = run_go("encrypt",writer["api_key"],content,aad)
            assert app(reader["api_key"]).decrypt(generated,aad) == content
    with server(api,store,env) as port:
        for blob in (old,new):
            assert app(reader["api_key"]).decrypt(blob,aad) == content
        control("DELETE","/api/auth/keys/"+reader["key_id"])
        denied(lambda: app(reader["api_key"]).decrypt(new,aad))
        assert app(survivor["api_key"]).decrypt(old,aad) == content
        if go:
            with client(go,port,dek) as run_go:
                assert run_go("decrypt",survivor["api_key"],new,aad) == content
                run_go("decrypt",reader["api_key"],generated,aad,expected=False)
                run_go("decrypt",survivor["api_key"],generated,b"other",expected=False)
        control("POST",f"/api/keys/{dek}/revoke",dict(reason="withdrawn wrapping key"))
        for blob in (old,new):
            denied(lambda: app(survivor["api_key"]).decrypt(blob,aad))
    assert len(wrap_lengths)==2
    print(json.dumps(dict(result="PASS", payload_bytes=len(content), payload_sha256=hashlib.sha256(content).hexdigest(),
                          wrapping_request_plaintext_lengths=wrap_lengths,
                          controls=["wrong AAD","wrong resource","modified payload","revoked reader","revoked wrapping key"],
                          both_versions_recovered_after_restart=True, python_go_interop_over_tls=bool(go),api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest())))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(str(Path(sys.argv[1]).resolve()),Path(tmp),str(Path(sys.argv[2]).resolve()) if len(sys.argv)>2 else None)
