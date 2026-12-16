"""Repeat the full native HTTP workload with independent Postgres clusters."""
import hashlib
import json
from pathlib import Path
import sys
import time

import pg_ha_native


def run(api, cli, root, count=100):
    if not __debug__ or count != 100:
        raise ValueError("requires assertions and 100 fresh runs")
    root.mkdir(exist_ok=False)
    paths = [api,cli] + [Path(__file__).with_name(name) for name in
        ["pg_ha_campaign.py","pg_ha_native.py","pg_ha_controller.py","pg_ha_rehearsal.py",
         "postgres_native_failover.py","postgres_replication_services.py","read_failover.py"]]
    def hashes():
        return {path.name:hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
    plan = dict(sha256=hashes(), count=count, maximum_seconds=30, started=time.time(),
                scope="disposable synchronous databases and local API gateway on one Docker host")
    (root/"plan.json").write_text(json.dumps(plan,indent=2))
    status = dict(state="RUNNING",completed=0,maximum_seconds=0)
    def save():
        tmp = root/"next.json"
        tmp.write_text(json.dumps(status,indent=2))
        tmp.replace(root/"state.json")
    save()
    try:
        with (root/"outcomes.jsonl").open("x") as results:
            for index in range(1,count+1):
                assert hashes() == plan["sha256"]
                target = root/f"run-{index:03d}"
                pg_ha_native.run(api,cli,target)
                receipt = json.loads((target/"report.json").read_text())
                assert receipt["result"] == "PASS"
                assert len(receipt["checks"]) >= 151 and all(c["passed"] for c in receipt["checks"])
                assert receipt["removed_network"] and all(receipt["removed_containers"].values())
                assert receipt["controller"]["old_writer_fenced"] and receipt["controller"]["acknowledged_floor_checked"]
                seconds = receipt["outage_to_verified_gateway_seconds"]
                assert 0 < seconds < 30
                print(json.dumps(dict(index=index,seconds=seconds,checks=len(receipt["checks"]),
                                      system_identifier=receipt["system_identifier"])),file=results,flush=True)
                status.update(completed=index,maximum_seconds=max(seconds,status["maximum_seconds"]))
                save()
        status["state"] = "PASS"
    except BaseException:
        status["state"] = "FAIL"
        raise
    finally:
        save()


if __name__ == "__main__":
    run(*(Path(p).resolve() for p in sys.argv[1:]))
