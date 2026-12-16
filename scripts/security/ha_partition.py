"""Exercise an actual replication network interruption on a disposable pair."""
import json
from pathlib import Path
import subprocess
import sys
import time
from pg_ha_rehearsal import MemoryPostgres


def run(output):
    if not __debug__:
        raise RuntimeError("assertions required")
    output.mkdir(exist_ok=False)
    cluster = MemoryPostgres()
    report = dict(result="FAIL")
    write = None
    try:
        cluster.create()
        primary = cluster.start("writer")
        cluster.permit_replication(primary)
        standby = cluster.start("reader", primary)
        cluster.synchronize(primary, standby)
        cluster.sql(primary, "CREATE TABLE invoices(id integer primary key); INSERT INTO invoices VALUES (10);")
        cluster.docker("network", "disconnect", cluster.network, standby)
        # Drain the old stream on the server without assuming a TCP timeout.
        cluster.sql(primary, "SELECT pg_terminate_backend(pid) FROM pg_stat_replication")
        cluster.wait(lambda: cluster.sql(primary, "SELECT count(*) FROM pg_stat_replication") == "0", "stream still connected")
        write = subprocess.Popen(["docker", "exec", primary, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1",
                                  "-c", "INSERT INTO invoices VALUES (20)"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        cluster.wait(lambda: cluster.sql(primary, "SELECT count(*) FROM pg_stat_activity WHERE wait_event='SyncRep'") == "1",
                     "write was not waiting on replication")
        assert write.poll() is None
        assert cluster.sql(standby, "SELECT pg_is_in_recovery()") == "t"
        assert cluster.sql(standby, "SELECT count(*) FROM invoices WHERE id=20") == "0"
        report.update(blocked=True, standby_read_only=True)
        start = time.monotonic()
        cluster.docker("network", "connect", cluster.network, standby)
        write.communicate(timeout=30)
        assert write.returncode == 0
        cluster.wait(lambda: cluster.sql(standby, "SELECT string_agg(id::text,',' ORDER BY id) FROM invoices") == "10,20",
                     "replica did not converge")
        elapsed = time.monotonic() - start
        assert elapsed < 30 and cluster.sql(primary, "SELECT pg_is_in_recovery()") == "f"
        report.update(result="PASS", reconnect_to_exact_read_seconds=elapsed, rows=2)
    finally:
        report["cleanup"] = cluster.close()
        if write and write.poll() is None:
            write.wait(timeout=15)
        (output / "receipt.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report))


if __name__ == "__main__":
    run(Path(sys.argv[1]))
