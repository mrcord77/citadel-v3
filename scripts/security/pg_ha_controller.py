"""Host-local PostgreSQL promotion with positive fencing and retained WAL floor.

The controller requires Docker administration on the old writer. It never treats
an unreachable SQL endpoint as proof of fencing. This profile operates one
host-owned pair and is unsuitable for independent coordinators or remote hosts.
"""
import json
import re
import time
from pathlib import Path


def promote(cluster, primary, standby, system_id, acknowledged_lsn, floor_path):
    started = time.monotonic()
    if primary not in cluster.nodes or standby not in cluster.nodes or primary == standby:
        raise RuntimeError("nodes must belong to this fixture")
    if not re.fullmatch(r"[0-9]{1,20}", system_id) or not re.fullmatch(r"[0-9A-Fa-f]{1,8}/[0-9A-Fa-f]{1,8}", acknowledged_lsn):
        raise RuntimeError("invalid system identity or WAL position")
    floor = json.loads(Path(floor_path).read_text())
    if floor != dict(system_identifier=system_id, acknowledged_lsn=acknowledged_lsn,
                     primary=primary, standby=standby):
        raise RuntimeError("retained promotion floor mismatch")
    if cluster.sql(standby, "SELECT system_identifier FROM pg_control_system()") != system_id:
        raise RuntimeError("standby system identity mismatch")
    if cluster.sql(standby, "SELECT pg_is_in_recovery()") != "t":
        raise RuntimeError("candidate is already a writer")
    if cluster.sql(standby, "SELECT COALESCE(pg_last_wal_replay_lsn() >= '" + acknowledged_lsn + "'::pg_lsn,false)") != "t":
        raise RuntimeError("candidate is behind retained acknowledgement floor")
    # Positive host fencing is mandatory even after SQL health checks fail.
    if cluster.docker("inspect", primary, "--format", "{{.State.Running}}") == "true":
        cluster.docker("kill", primary)
    if cluster.docker("inspect", primary, "--format", "{{.State.Running}}") != "false":
        raise RuntimeError("old writer could not be fenced")
    # The standby's base backup can predate ALTER SYSTEM on the old primary.
    # Install the write requirement before promotion, while it is read-only.
    cluster.sql(standby, "ALTER SYSTEM SET synchronous_standby_names='FIRST 1 (citadel_standby)'")
    cluster.sql(standby, "SELECT pg_reload_conf()")
    cluster.sql(standby, "SELECT pg_promote(true,30)")
    if cluster.sql(standby, "SELECT pg_is_in_recovery()") != "f":
        raise RuntimeError("promotion failed")
    # Retain strict synchronous writes. A new synchronous replica must join
    # before clients may acknowledge writes on the new primary.
    if cluster.sql(standby, "SHOW synchronous_standby_names") != "FIRST 1 (citadel_standby)":
        raise RuntimeError("synchronous write requirement unexpectedly changed")
    return dict(result="PROMOTED", old_writer_fenced=True, acknowledged_floor_checked=True,
                seconds=time.monotonic()-started)


def wait_and_promote(cluster, primary, standby, system_id, acknowledged_lsn, floor_path,
                     failed_probes=3, interval=.1, timeout=10):
    deadline = time.monotonic()+timeout
    missed = 0
    while time.monotonic() < deadline:
        try:
            healthy = cluster.sql(primary, "SELECT NOT pg_is_in_recovery()") == "t"
        except Exception:
            healthy = False
        missed = 0 if healthy else missed+1
        if missed >= failed_probes:
            result = promote(cluster,primary,standby,system_id,acknowledged_lsn,floor_path)
            result["failed_probes"] = missed
            return result
        time.sleep(interval)
    raise RuntimeError("writer did not fail before observation deadline")
