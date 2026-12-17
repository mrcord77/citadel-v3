"""Actual Citadel native HTTP qualification with host-fenced automatic promotion.

Uses the established native-state test matrix. The monitor promotes PostgreSQL
automatically. The coordinator still restarts the API endpoints explicitly.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import hashlib
from pathlib import Path

import postgres_native_failover as scenario
from pg_ha_controller import SQLMonitor, wait_and_promote
from pg_ha_rehearsal import MemoryPostgres
from postgres_replication_services import StreamingPostgres


def run(api, cli, output):
    controller = output.parent / (output.name + "-controller.json")
    floor = output.parent / (output.name + "-floor.json")

    class AutomatedPostgres(MemoryPostgres):
        def docker(self, *arguments, input=None):
            if arguments and arguments[0] == "run" and any(str(value).endswith("-lagging") for value in arguments):
                # This retained stale-control container must survive stop/start.
                # Its disposable Docker volume is removed by the shared cleanup.
                return StreamingPostgres.docker(self,*arguments,input=input)
            return super().docker(*arguments,input=input)

    def automatic_promotion(cluster,primary,standby):
        identity=cluster.sql(primary,"SELECT system_identifier FROM pg_control_system()")
        lsn=cluster.sql(primary,"SELECT pg_current_wal_flush_lsn()")
        floor.write_text(json.dumps(dict(system_identifier=identity,
            acknowledged_lsn=lsn,primary=primary,standby=standby)))
        monitor = SQLMonitor(cluster, primary, standby)
        with ThreadPoolExecutor(1) as pool:
            pending=pool.submit(wait_and_promote,cluster,primary,standby,identity,lsn,floor,monitor=monitor)
            cluster.docker("kill",primary)
            receipt=pending.result(timeout=30)
        receipt["scope"]="automatic database promotion; coordinator restarts Citadel APIs on new endpoint"
        controller.write_text(json.dumps(receipt,indent=2))

    scenario.run(api,cli,output,cluster_factory=AutomatedPostgres,promotion=automatic_promotion)
    report_path=output/"report.json"
    report=json.loads(report_path.read_text())
    report["scope"]="One local Docker host. Two native-core HTTP replicas, strict synchronous PostgreSQL replication, automatic monitor promotion after positive old-writer fencing, coordinator API restart behind a fixed loopback reader with admission checks. A separate stale physical clone tests native generation refusal. No production traffic manager, independent-host recovery, replicated checkpoints or whole-KMS RPO claim."
    report["controller"]=json.loads(controller.read_text())
    report["source_sha256"]={name:hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                              for name in ("read_failover.py","pg_ha_native.py","pg_ha_controller.py","pg_ha_rehearsal.py","postgres_native_failover.py")}
    report_path.write_text(json.dumps(report,indent=2)+"\n")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("api","cli","output"):
        parser.add_argument(name,type=Path)
    args=parser.parse_args()
    run(args.api.resolve(),args.cli.resolve(),args.output.resolve())
