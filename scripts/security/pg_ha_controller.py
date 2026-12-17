"""Host-local PostgreSQL promotion with positive fencing and retained WAL floor.

The controller requires Docker administration on the old writer. It never treats
an unreachable SQL endpoint as proof of fencing. This profile operates one
host-owned pair and is unsuitable for independent coordinators or remote hosts.
"""
import contextlib
import json
import psycopg2
import re
import time
from pathlib import Path


class SQLMonitor:
    """Probe PostgreSQL itself. Docker is reserved for enforcing the writer fence."""

    def __init__(self, cluster, primary, standby):
        self.dsn = {node: cluster.connect(node) for node in (primary, standby)}

    def sql(self, node, statement):
        with contextlib.closing(psycopg2.connect(
                self.dsn[node], connect_timeout=2, options="-c statement_timeout=5000")) as connection:
            connection.autocommit = True
            with connection.cursor() as cursor:
                cursor.execute(statement)
                if not cursor.description:
                    return None
                value = cursor.fetchone()[0]
                if isinstance(value, bool):
                    return "t" if value else "f"
                return str(value)


def promote(cluster, primary, standby, system_id, acknowledged_lsn, floor_path, monitor=None):
    started = time.monotonic()
    if primary not in cluster.nodes or standby not in cluster.nodes or primary == standby:
        raise RuntimeError("nodes must belong to this fixture")
    if not re.fullmatch(r"[0-9]{1,20}", system_id) or not re.fullmatch(r"[0-9A-Fa-f]{1,8}/[0-9A-Fa-f]{1,8}", acknowledged_lsn):
        raise RuntimeError("invalid system identity or WAL position")
    floor = json.loads(Path(floor_path).read_text())
    if floor != dict(system_identifier=system_id, acknowledged_lsn=acknowledged_lsn,
                     primary=primary, standby=standby):
        raise RuntimeError("retained promotion floor mismatch")
    monitor = monitor or SQLMonitor(cluster, primary, standby)
    if monitor.sql(standby, "SELECT system_identifier FROM pg_control_system()") != system_id:
        raise RuntimeError("standby system identity mismatch")
    if monitor.sql(standby, "SELECT pg_is_in_recovery()") != "t":
        raise RuntimeError("candidate is already a writer")
    if monitor.sql(standby, "SELECT COALESCE(pg_last_wal_replay_lsn() >= '" + acknowledged_lsn + "'::pg_lsn,false)") != "t":
        raise RuntimeError("candidate is behind retained acknowledgement floor")
    # Positive host fencing is mandatory even after SQL health checks fail.
    if cluster.docker("inspect", primary, "--format", "{{.State.Running}}") == "true":
        cluster.docker("kill", primary)
    if cluster.docker("inspect", primary, "--format", "{{.State.Running}}") != "false":
        raise RuntimeError("old writer could not be fenced")
    # The standby's base backup can predate ALTER SYSTEM on the old primary.
    # Install the write requirement before promotion, while it is read-only.
    monitor.sql(standby, "ALTER SYSTEM SET synchronous_standby_names='FIRST 1 (citadel_standby)'")
    monitor.sql(standby, "SELECT pg_reload_conf()")
    if monitor.sql(standby, "SHOW synchronous_standby_names") != "FIRST 1 (citadel_standby)":
        raise RuntimeError("strict synchronous policy unavailable before promotion")
    if monitor.sql(standby, "SELECT pg_promote(true,4)") != "t":
        raise RuntimeError("promotion did not finish")
    if monitor.sql(standby, "SELECT pg_is_in_recovery()") != "f":
        raise RuntimeError("promotion failed")
    # Retain strict synchronous writes. A new synchronous replica must join
    # before clients may acknowledge writes on the new primary.
    if monitor.sql(standby, "SHOW synchronous_standby_names") != "FIRST 1 (citadel_standby)":
        raise RuntimeError("synchronous write requirement unexpectedly changed")
    return dict(result="PROMOTED", old_writer_fenced=True, acknowledged_floor_checked=True,
                seconds=time.monotonic()-started)


def wait_and_promote(cluster, primary, standby, system_id, acknowledged_lsn, floor_path,
                     failed_probes=3, interval=.1, timeout=10, monitor=None):
    monitor = monitor or SQLMonitor(cluster, primary, standby)
    started = time.monotonic()
    deadline = started+timeout
    probes = []
    missed = 0
    while time.monotonic() < deadline:
        before = time.monotonic()
        try:
            healthy = monitor.sql(primary, "SELECT NOT pg_is_in_recovery()") == "t"
        except psycopg2.OperationalError:
            healthy = False
        probes.append(dict(seconds=time.monotonic()-before, healthy=healthy))
        if time.monotonic() >= deadline:
            break
        missed = 0 if healthy else missed+1
        if missed >= failed_probes:
            result = promote(cluster,primary,standby,system_id,acknowledged_lsn,floor_path,monitor)
            result["probes"] = probes
            result["detection_and_promotion_seconds"] = time.monotonic()-started
            result["failed_probes"] = missed
            return result
        time.sleep(interval)
    raise RuntimeError("writer did not fail before observation deadline")
