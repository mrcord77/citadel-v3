"""Exercise acknowledged Citadel replay claims across a fenced PostgreSQL promotion."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

from replica_revocation import request, server_process
from postgres_replication_services import StreamingPostgres


def run(api, output):
    cluster = StreamingPostgres()
    network, password = cluster.network, cluster.password
    receipt = {"result": "FAIL", "started_utc": datetime.now(timezone.utc).isoformat(), "run_id": network, "api_sha256": hashlib.sha256(api.read_bytes()).hexdigest(), "checks": []}
    docker, sql, wait_for = cluster.docker, cluster.sql, cluster.wait
    start, connect = cluster.start, cluster.connect

    def check(description, condition):
        if not condition:
            raise AssertionError(description)
        receipt["checks"].append(description)

    def synchronize(primary, standby):
        cluster.synchronize(primary, standby)
        check("standby is in recovery before handover", True)

    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise ValueError("a new results filename is required")
    cluster.create()
    try:
        receipt["postgres_image_id"] = docker("image","inspect",cluster.image,"--format","{{.Id}}")
        original = start("original")
        docker("exec",original,"sh","-ec",'echo "host replication postgres all scram-sha-256" >> "$PGDATA/pg_hba.conf"')
        sql(original,"SELECT pg_reload_conf()")
        receipt["system_identifier"]=sql(original,"SELECT system_identifier FROM pg_control_system()")
        replica = start("replica",original)
        synchronize(original,replica)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            retained = root/"retained"
            retained.mkdir(mode=0o700)
            master,admin = secrets.token_bytes(32),secrets.token_hex(32)
            env = {k:v for k,v in os.environ.items() if not k.startswith("CITADEL_")}
            env.update(CITADEL_MASTER_KEY=master.hex(),CITADEL_ENV="production",
                       CITADEL_API_KEY_HASH=hmac.new(master,admin.encode(),hashlib.sha256).hexdigest(),
                       CITADEL_REPLAY_STORE="postgres",CITADEL_POSTGRES_URL=connect(original),
                       CITADEL_POSTGRES_REPLAY_NAMESPACE=network,
                       CITADEL_POSTGRES_REPLAY_CHECKPOINT_DIR=str(retained),CITADEL_DATA_DIR=str(root/"native"))
            subprocess.run([str(api),"--init-postgres-replay"],env=env,check=True,capture_output=True,timeout=15)
            plaintext=base64.b64encode(b"invoice\0"+secrets.token_bytes(32)).decode()
            receipt["invoice_sha256"]=hashlib.sha256(base64.b64decode(plaintext)).hexdigest()
            with server_process(str(api),root/"native",env) as (port,_):
                parent=None
                for kind in ("Root","Domain","KeyEncrypting","DataEncrypting"):
                    body={"name":"failover","key_type":kind}
                    if parent: body["parent_id"]=parent
                    status,response=request(port,"POST","/api/keys",admin,body)
                    check("create "+kind,status==201)
                    parent=response["key_id"]
                    check("activate "+kind,request(port,"POST",f"/api/keys/{parent}/activate",admin,{})[0]==200)
                messages=[]
                for _ in range(2):
                    status,blob=request(port,"POST",f"/api/keys/{parent}/encrypt",admin,{"plaintext":plaintext,"aad":"ha","context":"invoice"})
                    check("encrypt invoice",status==200)
                    messages.append({"blob":blob,"aad":"ha","context":"invoice"})
                status,body=request(port,"POST","/api/decrypt",admin,messages[0])
                check("original leader acknowledged one exact invoice",status==200 and body.get("plaintext")==plaintext)
                receipt["replication_before_loss"]=sql(original,"SELECT sync_state || ':' || state FROM pg_stat_replication")
                receipt["acknowledged_flush_lsn"]=sql(original,"SELECT pg_current_wal_flush_lsn()")
                wait_for(lambda: sql(replica,"SELECT pg_last_wal_replay_lsn() >= '"+receipt["acknowledged_flush_lsn"]+"'::pg_lsn")=="t","standby did not replay acknowledged WAL")
                docker("kill",original)
                check("old leader fenced prior to promotion",docker("inspect",original,"--format","{{.State.Running}}")=="false")
                status,body=request(port,"POST","/api/decrypt",admin,messages[1])
                check("disconnected service withholds unused invoice",status>=400 and "plaintext" not in body)
            sql(replica,"SELECT pg_promote(true,30)")
            check("promotion preserved physical database identity",sql(replica,"SELECT system_identifier FROM pg_control_system()")==receipt["system_identifier"])
            check("promoted server is writable",sql(replica,"SELECT pg_is_in_recovery()")=="f")
            # Do not rejoin the stale writer or resume the API without a replacement synchronous replica.
            replacement=start("replacement",replica)
            synchronize(replica,replacement)
            env["CITADEL_POSTGRES_URL"]=connect(replica)
            with server_process(str(api),root/"native",env) as (port,_):
                for index, expected in [(0,400),(1,200),(1,400)]:
                    status,body=request(port,"POST","/api/decrypt",admin,messages[index])
                    check(f"promoted claim {index} returns {expected}",status==expected and (body.get("plaintext")==plaintext if expected==200 else "plaintext" not in body))
            receipt["replication_after_promotion"]=sql(replica,"SELECT sync_state || ':' || state FROM pg_stat_replication")
            receipt["original_remained_fenced"]=docker("inspect",original,"--format","{{.State.Running}}")=="false"
            check("original writer stayed stopped through recovery",receipt["original_remained_fenced"])
            receipt["result"]="PASS"
            receipt["scope"]="One physical host, disposable PostgreSQL streaming replicas, manual fencing/promotion, same native key store and independently retained replay checkpoint. No automatic failover or whole-KMS RPO claim."
    except Exception as error:
        receipt["error"]=str(error).replace(password,"[redacted]")
        raise RuntimeError(receipt["error"]) from None
    finally:
        receipt.update(cluster.close())
        receipt["finished_utc"]=datetime.now(timezone.utc).isoformat()
        output.write_text(json.dumps(receipt,indent=2)+"\n")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api",type=Path)
    parser.add_argument("output",type=Path)
    args=parser.parse_args()
    run(args.api.resolve(),args.output.resolve())