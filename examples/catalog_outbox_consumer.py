"""Apply one leased Citadel metadata event to an idempotent SQLite projection."""

import argparse
import json
import os
from pathlib import Path
import sqlite3
import urllib.request


def apply_event(database, event):
    if event.get("event_type") not in ("resource.created", "resource.updated"):
        raise ValueError("unsupported resource event")
    identity, payload = event["event_id"], event["payload"]
    if (
        not isinstance(identity, str)
        or len(identity) != 32
        or any(c not in "0123456789abcdef" for c in identity)
    ):
        raise ValueError("invalid event identity")
    name, revision = payload["name"], payload["revision"]
    if (
        not isinstance(name, str)
        or not isinstance(revision, int)
        or not 1 <= revision < 2**64
    ):
        raise ValueError("invalid resource identity or revision")
    encoded = json.dumps(event, sort_keys=True, separators=(",", ":"))
    metadata = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    with sqlite3.connect(database, timeout=5) as connection:
        connection.execute("PRAGMA synchronous=FULL")
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS consumed_events (event_id TEXT PRIMARY KEY, event_json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS resource_metadata (name TEXT PRIMARY KEY, revision TEXT NOT NULL, metadata_json TEXT NOT NULL);
        """)
        connection.execute("BEGIN IMMEDIATE")
        prior = connection.execute(
            "SELECT event_json FROM consumed_events WHERE event_id=?", (identity,)
        ).fetchone()
        if prior is not None:
            if prior[0] != encoded:
                raise ValueError("event identity reused with different content")
            return False
        current = connection.execute(
            "SELECT revision,metadata_json FROM resource_metadata WHERE name=?", (name,)
        ).fetchone()
        if (
            current is not None
            and int(current[0]) == revision
            and current[1] != metadata
        ):
            raise ValueError("resource revision reused with different metadata")
        if current is None or int(current[0]) < revision:
            connection.execute(
                "INSERT INTO resource_metadata (name,revision,metadata_json) VALUES (?,?,?) "
                "ON CONFLICT(name) DO UPDATE SET revision=excluded.revision,metadata_json=excluded.metadata_json",
                (name, str(revision), metadata),
            )
        connection.execute(
            "INSERT INTO consumed_events (event_id,event_json) VALUES (?,?)",
            (identity, encoded),
        )
    return True


def consume_once(base_url, token, tenant, worker, database):
    def post(path, payload):
        req = urllib.request.Request(
            base_url.rstrip("/") + path,
            method="POST",
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
            data=json.dumps(payload).encode(),
        )
        with urllib.request.urlopen(req, timeout=12) as response:
            raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError("outbox response exceeds bound")
            return json.loads(raw)

    prefix = "/api/v2/kms/tenants/" + tenant + "/outbox"
    delivery = post(prefix + "/claim", dict(worker_id=worker, lease_seconds=30))
    if delivery["event"] is None:
        return dict(event_id=None, applied=False, acknowledged=False)
    event = delivery["event"]
    if event["payload"]["tenant_id"] != tenant:
        raise ValueError("outbox event belongs to another tenant")
    applied = apply_event(database, event)
    post(
        prefix + "/" + event["event_id"] + "/ack",
        dict(worker_id=worker, lease_token=delivery["lease_token"]),
    )
    return dict(event_id=event["event_id"], applied=applied, acknowledged=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--worker", required=True)
    parser.add_argument("--database", type=Path, required=True)
    args = parser.parse_args()
    print(
        json.dumps(
            consume_once(
                args.url,
                os.environ["CITADEL_API_TOKEN"],
                args.tenant,
                args.worker,
                args.database,
            )
        )
    )
