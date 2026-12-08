"""Prepare and verify one SQLite record across an offline provider approval."""

import argparse
import json
import os
import re
import sqlite3
from contextlib import closing
from urllib.parse import quote, urlsplit
from urllib.request import Request, build_opener

from migrate_records_sqlite import NoRedirect, identity


def stage(db, record, destination, call, *, finish=False):
    db.execute("""CREATE TABLE IF NOT EXISTS citadel_migration_stage (
        record_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, destination TEXT NOT NULL,
        candidate TEXT NOT NULL, targets TEXT NOT NULL)""")
    row = db.execute(
        "SELECT revision,blob,aad,context FROM records WHERE id=?", (record,)
    ).fetchone()
    if row is None:
        raise ValueError("unknown record")
    revision, raw, aad, context = row
    source = json.loads(raw)
    pending = db.execute(
        "SELECT revision,destination,candidate,targets FROM citadel_migration_stage WHERE record_id=?",
        (record,),
    ).fetchone()
    if identity(source) == (3, destination):
        if pending:
            raise ValueError("stage conflicts with current destination")
        status, verified, _ = call(
            "migrate",
            dict(
                blob=source,
                candidate=source,
                destination_key_id=destination,
                aad=aad,
                context=context,
            ),
        )
        if status != 200 or verified != source:
            raise ValueError("current destination verification failed")
        return {"state": "already verified", "revision": revision}
    payload = dict(
        blob=source, aad=aad, context=context, destination_key_id=destination
    )
    if not finish and pending and pending[:2] == (revision, destination):
        return {
            "state": "awaiting approval",
            "revision": revision,
            "targets": json.loads(pending[3]),
        }
    if pending and pending[1] != destination:
        raise ValueError("another destination has a pending stage")
    if not finish:
        status, candidate, headers = call("migrate/prepare", payload)
        if status != 202 or identity(candidate) != (3, destination):
            raise ValueError("unexpected migration candidate")
        targets = {}
        for kind, version in (("xwing", "provider_version"), ("hqc", "hqc_version")):
            digest = headers.get(f"citadel-{kind}-ciphertext-sha256", "")
            if not re.fullmatch("[0-9a-f]{64}", digest):
                raise ValueError("missing ciphertext receipt")
            targets[kind] = {"version": candidate[version], "sha256": digest}
        # The source and any previous stage must still match the snapshot.
        with db:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute(
                "SELECT revision,blob,aad,context FROM records WHERE id=?", (record,)
            ).fetchone()
            if current != row:
                raise ValueError("source changed during preparation")
            seen = db.execute(
                "SELECT revision,destination,candidate,targets FROM citadel_migration_stage WHERE record_id=?",
                (record,),
            ).fetchone()
            if seen != pending:
                raise ValueError("concurrent stage change; repeat preparation")
            db.execute(
                "INSERT OR REPLACE INTO citadel_migration_stage VALUES (?,?,?,?,?)",
                (
                    record,
                    revision,
                    destination,
                    json.dumps(candidate),
                    json.dumps(targets),
                ),
            )
        return {"state": "awaiting approval", "revision": revision, "targets": targets}
    if pending is None or pending[:2] != (revision, destination):
        raise ValueError("prepare the current revision before committing")
    candidate = json.loads(pending[2])
    status, verified, _ = call("migrate", dict(payload, candidate=candidate))
    if status != 200 or verified != candidate:
        raise ValueError("destination verification failed")
    with db:
        changed = db.execute(
            "UPDATE records SET blob=?, revision=revision+1 WHERE id=? AND revision=? AND blob=? AND aad=? AND context=?",
            (pending[2], record, *row),
        ).rowcount
        cleared = db.execute(
            "DELETE FROM citadel_migration_stage WHERE record_id=? AND revision=? AND destination=? AND candidate=?",
            (record, revision, destination, pending[2]),
        ).rowcount
        if (changed, cleared) != (1, 1):
            raise ValueError("concurrent change; active record preserved")
    return {"state": "committed", "revision": revision + 1}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "commit"))
    parser.add_argument("database")
    parser.add_argument("record")
    parser.add_argument("destination")
    args = parser.parse_args()
    origin = os.environ["CITADEL_API_URL"].rstrip("/")
    if urlsplit(origin).scheme != "https":
        parser.error("CITADEL_API_URL requires HTTPS")
    client = build_opener(NoRedirect)

    def call(operation, payload):
        req = Request(
            f"{origin}/api/v2/records/{quote(args.record, safe='')}/{operation}",
            headers={
                "Authorization": "Bearer " + os.environ["CITADEL_API_KEY"],
                "Content-Type": "application/json",
            },
            data=json.dumps(payload).encode(),
        )
        with client.open(req, timeout=30) as res:
            return res.status, json.load(res), res.headers

    with closing(sqlite3.connect(args.database)) as db:
        print(
            json.dumps(
                stage(
                    db,
                    args.record,
                    args.destination,
                    call,
                    finish=args.action == "commit",
                )
            )
        )
