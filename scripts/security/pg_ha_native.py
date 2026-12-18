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
        def __init__(self):
            super().__init__()
            self.live_monitor = None
            self.mappings = {}

        def prepare_cutover(self, primary, standby, follower):
            # Retain only the disposable network's fixed port mappings. The
            # isolated, stopped lagging control gets a fresh mapping on restart.
            for node in (primary, standby, follower):
                self.mappings[node] = super().connect(node)
            self.live_monitor = SQLMonitor(self, primary, standby)
            self.live_monitor.dsn[follower] = self.mappings[follower]

        def connect(self, node, user="postgres"):
            if node not in self.mappings:
                return super().connect(node, user)
            if user not in ("postgres", "native_ha_runtime"):
                raise ValueError("unexpected live database role")
            return self.mappings[node].replace(" user=postgres ", f" user={user} ")

        def sql(self, node, statement):
            if self.live_monitor and node in self.mappings:
                # Only role, replication and single-value snapshot queries are
                # used on these three nodes once the cutover starts.
                return self.live_monitor.sql(node, statement)
            return super().sql(node, statement)

        def synchronize(self, primary, standby):
            if not self.live_monitor:
                return super().synchronize(primary, standby)
            if self.sql(primary, "SHOW synchronous_standby_names") != "FIRST 1 (citadel_standby)":
                raise RuntimeError("required synchronous partner policy missing")
            self.wait(lambda: self.sql(primary,
                "SELECT count(*) FROM pg_stat_replication WHERE sync_state='sync' "
                "AND state='streaming' AND application_name='citadel_standby'") == "1",
                "new writer lacks a synchronous follower")
            if self.sql(standby, "SELECT pg_is_in_recovery()") != "t":
                raise RuntimeError("replacement is not a standby")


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
        monitor = cluster.live_monitor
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
