"""Verify accepted denials with an unavailable journal and after backup restoration."""
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

from replica_revocation import request, server, server_process


def run(api, cli, root):
    journal, checkpoint, data = [root / n for n in ("journal", "checkpoint", "data")]
    journal.mkdir()
    checkpoint.mkdir()
    master, token = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k:v for k,v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
               CITADEL_MASTER_KEY=master.hex(), CITADEL_API_KEY_HASH=hmac.new(master,token.encode(),hashlib.sha256).hexdigest(),
               CITADEL_REVOCATION_DIR=str(journal), CITADEL_CHECKPOINT_DIR=str(checkpoint),
               CITADEL_RATE_LIMIT_BURST="1000")
    def backup(path,*args):
        subprocess.run([cli,"backup",*args],env=dict(env,CITADEL_DATA_DIR=str(path)),check=True)
    backup(data,"init-revocations")
    with server(api,data,env): pass
    authority=root/"credentials"
    (data/"api-keys.json").replace(authority)
    env["CITADEL_API_KEYS_PATH"]=str(authority)
    def call(method,path,d=None,who=token,codes=(200,)):
        status,body=request(port,method,path,who,d)
        assert status in codes,(method,path,status,codes)
        if status>=400: assert not isinstance(body,dict) or "plaintext" not in body
        return body
    with server(api,data,env) as port:
        parent=None
        for kind in ("Root","Domain","KeyEncrypting","DataEncrypting"):
            spec={"key_type":kind,"name":kind}
            if parent: spec["parent_id"]=parent
            parent=call("POST","/api/keys",spec,codes=(201,))["key_id"]
            call("POST",f"/api/keys/{parent}/activate",{})
            if kind=="Domain":domain=parent
        key=parent
        credential=call("POST","/api/auth/keys",{"name":"reader","scopes":["record-read"],"allowed_domains":[domain]},codes=(201,))
        blob=call("POST",f"/api/v1/keys/{key}/records/r/encrypt",{"plaintext":"recover me","aad":"","context":""})
    record={"blob":blob,"aad":"","context":""}
    route="/api/v1/records/r/decrypt"
    key_op=f"/api/v1/revocations/keys/{key}"
    cred_op="/api/v1/revocations/credentials/"+credential["key_id"]
    backup(data,"create",root/"old.bak")
    with server_process(api,data,env) as (port,process):
        assert call("POST",route,record)["plaintext"]=="recover me"
        checkpoint.rename(root/"offline-checkpoint")
        call("PUT",key_op,codes=(503,))
        (root/"offline-checkpoint").rename(checkpoint)
        call("GET",key_op,codes=(404,))
        journal.rename(root/"offline-journal")
        call("PUT",key_op,who=credential["api_key"],codes=(403,))
        first=call("POST",f"/api/keys/{key}/revoke",{"reason":"retired"},codes=(202,))
        assert first==call("PUT",key_op,codes=(202,))
        assert first["status"]=="pending" and first["operation_id"]==key
        call("POST",route,record,codes=(503,))
        assert call("PUT",cred_op)["status"]=="completed"
        assert call("PUT",cred_op)["status"]=="completed"
        process.kill()
        process.wait(timeout=5)
    (root/"offline-journal").rename(journal)
    with server(api,data,env) as port:
        call("POST",route,record,codes=(400,))
        call("POST",route,record,credential["api_key"],codes=(401,))
        for _ in range(50):
            if call("GET",key_op)["status"]=="completed":break
            time.sleep(.1)
        else:raise AssertionError("accepted request did not finish")
    restored=root/"restored"
    backup(restored,"restore",root/"old.bak")
    with server(api,restored,env) as port:
        call("POST",route,record,codes=(400,))
        call("POST",route,record,credential["api_key"],codes=(401,))
        assert call("GET",key_op)["status"]=="completed"
        assert call("GET",cred_op)["status"]=="completed"
    print("PASS accepted key and credential denials survive outage, caller loss, restart and stale backup")


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(*[str(Path(p).resolve()) for p in sys.argv[1:]],Path(tmp))
