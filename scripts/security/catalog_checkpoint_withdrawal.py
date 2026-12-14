"""Actual catalog publication controls while its external checkpoint is withdrawn."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import time


def verify_checkpoint_withdrawal(*, port, project, tenant, token, revoked_token,
                                 checkpoint, current, request, call, sql, check,
                                 recover_invoice, controls):
    lease = Path(str(checkpoint) + ".lock")
    held = Path(str(lease) + ".missing-held")
    lease.rename(held)
    try:
        status, body = request(port, "GET", project, token)
        controls.append({"factor": "missing-lease-before-read", "status": status,
                         "recreated": lease.exists(), "response": body})
        check("catalog read refuses a missing checkpoint lease", status == 503)
        check("catalog read never recreates its missing lease", not lease.exists())
    finally:
        if lease.exists():
            lease.rename(Path(str(lease) + ".unexpected-recreation"))
        held.rename(lease)
    check("original catalog lease restores exact metadata", call(port, "GET", project, token) == current)

    resource = project.removeprefix("/api/v2/kms/")
    # Only our changed metadata labels enter this delay. An outbox claim that
    # changes the generation alone cannot supply the mutation witness.
    sql("CREATE FUNCTION citadel_state.delay_checkpoint_catalog() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.payload IS DISTINCT FROM OLD.payload AND convert_from(NEW.payload,'UTF8')::jsonb->'resources'->'" + resource + "'->'labels'->>'checkpoint-inflight' IS NOT NULL THEN PERFORM pg_sleep(1.5); END IF; RETURN NEW; END $$; CREATE TRIGGER delay_checkpoint_catalog BEFORE UPDATE ON citadel_state.catalogs FOR EACH ROW EXECUTE FUNCTION citadel_state.delay_checkpoint_catalog()")
    try:
        for factor, target, replaced in [("floor", checkpoint, False), ("lease", lease, False), ("replaced-lease", lease, True)]:
            operation = "catalog-checkpoint-inflight-" + factor
            payload = {"expected_revision": current["revision"], "labels": {"checkpoint-inflight": factor}}
            retained = Path(str(target) + ".inflight-held")
            with ThreadPoolExecutor(max_workers=1) as workers:
                pending = workers.submit(request, port, "PATCH", project, token, payload, operation)
                deadline = time.monotonic() + 5
                while sql("SELECT count(*) FROM pg_stat_activity WHERE wait_event='PgSleep' AND query LIKE 'UPDATE citadel_state.catalogs%'") != "1":
                    assert not pending.done() and time.monotonic() < deadline, "delayed catalog UPDATE was not witnessed"
                    time.sleep(.02)
                check("actual catalog UPDATE witnessed before " + factor + " withdrawal", True)
                target.rename(retained)
                replacement_inode = None
                if replaced:
                    target.write_bytes(b"")
                    replacement_inode = target.stat().st_ino
                try:
                    status, body = pending.result(timeout=15)
                    exists = target.exists()
                    controls.append({"factor": factor, "status": status, "response": body,
                                     "target_exists": exists,
                                     "replacement_preserved": replaced and exists and target.stat().st_ino == replacement_inode})
                    check("in-flight catalog " + factor + " withdrawal refuses acknowledgement", status == 503)
                    if replaced:
                        check("catalog publication preserves replacement lease inode", exists and target.stat().st_ino == replacement_inode)
                    else:
                        check("catalog publication cannot recreate withdrawn " + factor, not exists)
                finally:
                    if target.exists():
                        if replaced:
                            target.unlink()
                        else:
                            target.rename(Path(str(target) + ".unexpected-recreation"))
                    retained.rename(target)
            operation_count = sql("SELECT count(*) FROM citadel_state.catalog_operations WHERE operation_id='" + operation + "'")
            event_count = sql("SELECT count(*) FROM citadel_state.catalog_outbox WHERE operation_id='" + operation + "'")
            check("unacknowledged catalog change committed one receipt and one event", operation_count == event_count == "1")
            current = call(port, "PATCH", project, token, payload, operation)
            check("catalog retry recovers its exact original labels", current["labels"] == payload["labels"])
            receipt = call(port, "GET", tenant + "/operations/" + operation, token)
            check("catalog recovery returns the exact original committed response", receipt["response_status"] == 200 and receipt["response"] == current)
            check("catalog recovery never duplicates its operation or outbox event", sql("SELECT count(*) FROM citadel_state.catalog_operations WHERE operation_id='" + operation + "'") == sql("SELECT count(*) FROM citadel_state.catalog_outbox WHERE operation_id='" + operation + "'") == "1")
            call(port, "GET", tenant + "/operations/" + operation, revoked_token, expected=401)
            recover_invoice()
            check("catalog checkpoint temporary files are cleaned", {path.name for path in checkpoint.parent.iterdir()} == {checkpoint.name, lease.name})
    finally:
        sql("DROP TRIGGER delay_checkpoint_catalog ON citadel_state.catalogs; DROP FUNCTION citadel_state.delay_checkpoint_catalog()")
    return current
