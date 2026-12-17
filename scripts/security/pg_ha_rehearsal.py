"""Disposable real PostgreSQL fencing, strict replication and promotion checks."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import time

from postgres_replication_services import StreamingPostgres
from pg_ha_controller import SQLMonitor, promote, wait_and_promote


class MemoryPostgres(StreamingPostgres):
    """Database fixtures use RAM; source and evidence remain on C."""
    def docker(self, *arguments, input=None):
        arguments=list(arguments)
        if arguments and arguments[0] == "run":
            index=arguments.index("--volume")
            arguments[index:index+2]=["--tmpfs","/pg:rw,size=134217728"]
        return super().docker(*arguments,input=input)


class TrialDatabase(MemoryPostgres):
    """Use SQL connections for the isolated controller trial, even on busy hosts."""
    def __init__(self):
        super().__init__()
        self.endpoints = {}

    def connect(self, node, user="postgres"):
        if node not in self.endpoints:
            self.endpoints[node] = super().connect(node, user)
        return self.endpoints[node]

    def sql(self, node, statement):
        import psycopg2
        try:
            return SQLMonitor(self, node, node).sql(node, statement)
        except psycopg2.OperationalError as exc:
            # The existing readiness loop retries failed probes during startup.
            raise subprocess.CalledProcessError(1, ["database readiness"]) from exc


def run(output):
    output.mkdir(parents=True,exist_ok=False)
    cluster=TrialDatabase()
    checks=[]
    report=dict(result="FAIL",checks=checks,scope="host-local RAM-backed PostgreSQL; no Citadel API in this test")
    def check(name, truth):
        checks.append(dict(check=name,passed=bool(truth)))
        if not truth: raise RuntimeError(name)
    try:
        cluster.create()
        primary=cluster.start("primary")
        cluster.permit_replication(primary)
        standby=cluster.start("standby",primary)
        cluster.synchronize(primary,standby)
        cluster.sql(primary,"CREATE TABLE invoices(id integer primary key, body text NOT NULL); INSERT INTO invoices VALUES (1,'invoice-one'),(2,'invoice-two');")
        system_id=cluster.sql(primary,"SELECT system_identifier FROM pg_control_system()")
        lsn=cluster.sql(primary,"SELECT pg_current_wal_flush_lsn()")
        cluster.wait(lambda:cluster.sql(standby,"SELECT pg_last_wal_replay_lsn() >= '"+lsn+"'::pg_lsn")=="t","acknowledged WAL not replayed")
        floor=output/"floor.json"
        retained=dict(system_identifier=system_id,acknowledged_lsn=lsn,primary=primary,standby=standby)
        floor.write_text(json.dumps(retained))
        try:
            promote(cluster,primary,standby,system_id,"FFFFFFFF/FFFFFFFF",floor)
        except RuntimeError:
            check("mismatched retained floor refuses promotion",cluster.sql(standby,"SELECT pg_is_in_recovery()") == "t")
        else: raise RuntimeError("floor mismatch accepted")
        future=dict(retained,acknowledged_lsn="FFFFFFFF/FFFFFFFF")
        floor.write_text(json.dumps(future))
        try:
            promote(cluster,primary,standby,system_id,future["acknowledged_lsn"],floor)
        except RuntimeError:
            check("behind-floor candidate remains standby",cluster.sql(standby,"SELECT pg_is_in_recovery()") == "t")
        else:raise RuntimeError("behind-floor candidate accepted")
        floor.write_text(json.dumps(retained))
        original_docker=cluster.docker
        def unavailable_fence(*arguments,input=None):
            if arguments[:2] == ("kill",primary):
                raise RuntimeError("injected fence authority failure")
            return original_docker(*arguments,input=input)
        cluster.docker=unavailable_fence
        try:
            promote(cluster,primary,standby,system_id,lsn,floor)
        except RuntimeError:
            check("failed fence keeps old writer and standby roles",cluster.sql(primary,"SELECT pg_is_in_recovery()") == "f" and cluster.sql(standby,"SELECT pg_is_in_recovery()") == "t")
        else:raise RuntimeError("promotion ignored unavailable fencing")
        finally:cluster.docker=original_docker
        monitor = SQLMonitor(cluster, primary, standby)
        with ThreadPoolExecutor(1) as workers:
            pending=workers.submit(wait_and_promote,cluster,primary,standby,system_id,lsn,floor,monitor=monitor)
            cluster.docker("kill",primary)
            report["promotion"]=pending.result(timeout=20)
        check("detection and promotion within 30 seconds",
              report["promotion"]["detection_and_promotion_seconds"] < 30)
        check("old writer fenced",cluster.docker("inspect",primary,"--format","{{.State.Running}}") == "false")
        check("standby became writer",cluster.sql(standby,"SELECT pg_is_in_recovery()") == "f")
        check("exact acknowledged rows survive",cluster.sql(standby,"SELECT string_agg(body,',' ORDER BY id) FROM invoices") == "invoice-one,invoice-two")
        blocked=subprocess.Popen(["docker","exec",standby,"psql","-U","postgres","-v","ON_ERROR_STOP=1","-c","INSERT INTO invoices VALUES (3,'waiting-for-partner');"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        time.sleep(.75)
        check("write acknowledgement blocks without synchronous partner",blocked.poll() is None)
        cluster.permit_replication(standby)
        replacement=cluster.start("replacement",standby)
        cluster.synchronize(standby,replacement)
        blocked.communicate(timeout=10)
        check("waiting write acknowledges after partner joins",blocked.returncode == 0)
        cluster.sql(standby,"INSERT INTO invoices VALUES (4,'after-failover');")
        lsn2=cluster.sql(standby,"SELECT pg_current_wal_flush_lsn()")
        cluster.wait(lambda:cluster.sql(replacement,"SELECT pg_last_wal_replay_lsn() >= '"+lsn2+"'::pg_lsn")=="t","replacement did not replay")
        check("replacement follows promoted timeline",cluster.sql(replacement,"SELECT body FROM invoices WHERE id=4") == "after-failover")
        check("replacement remains read only",cluster.sql(replacement,"SELECT pg_is_in_recovery()") == "t")
        check("original writer remains fenced",cluster.docker("inspect",primary,"--format","{{.State.Running}}") == "false")
        report["image_id"]=cluster.docker("image","inspect",cluster.image,"--format","{{.Id}}")
        report["result"]="PASS"
    except Exception as error:
        report["error"]=str(error)
        raise
    finally:
        report["cleanup"]=cluster.close()
        report["source_sha256"]={name:hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                                  for name in ("pg_ha_rehearsal.py","pg_ha_controller.py")}
        (output/"receipt.json").write_text(json.dumps(report,indent=2)+"\n")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    args=parser.parse_args()
    run(args.output.resolve())
