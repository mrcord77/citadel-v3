"""Migrate application records in SQLite, with optimistic concurrency and resumable batches.

Schema: records(id TEXT PRIMARY KEY, revision INTEGER, blob TEXT, aad TEXT, context TEXT).
Every application writer must increment revision on each change. IDs must never be reused.
Set CITADEL_API_URL to an HTTPS origin and CITADEL_API_KEY to a scoped migration credential.
"""
import argparse
import json
import os
import sqlite3
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def migrate(db, destination, convert):
    updated = conflicts = 0
    last = None
    while True:
        rows = db.execute("SELECT id,revision,blob,aad,context FROM records "
                          "WHERE (? IS NULL OR id > ?) ORDER BY id LIMIT 100", (last, last)).fetchall()
        if not rows:
            return updated, conflicts
        for last, version, raw, aad, context in rows:
            old = json.loads(raw)
            if old["key_id"] == destination:
                continue
            new = convert(last, dict(blob=old, aad=aad, context=context, destination_key_id=destination))
            if new.get("key_id") != destination or not new.get("ciphertext_hex"):
                raise ValueError("unexpected migration response")
            with db:
                changed = db.execute("UPDATE records SET blob=?,revision=revision+1 WHERE id=? AND revision=?",
                                     (json.dumps(new), last, version)).rowcount
            updated += changed
            conflicts += 1 - changed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    parser.add_argument("destination")
    args = parser.parse_args()
    origin = os.environ["CITADEL_API_URL"].rstrip("/")
    if urlsplit(origin).scheme != "https":
        parser.error("CITADEL_API_URL requires HTTPS")
    token = os.environ["CITADEL_API_KEY"]
    client = build_opener(NoRedirect)

    def convert(record, payload):
        url = origin + "/api/v1/records/" + quote(record, safe="") + "/migrate"
        req = Request(url, data=json.dumps(payload).encode(),
                      headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        with client.open(req, timeout=30) as response:
            return json.load(response)

    with sqlite3.connect(args.database) as db:
        updated, conflicts = migrate(db, args.destination, convert)
    print(f"Updated {updated} records, encountered {conflicts} concurrent changes.")
    raise SystemExit(2 if conflicts else 0)
