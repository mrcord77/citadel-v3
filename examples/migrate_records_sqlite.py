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


def identity(blob):
    if "format" in blob:
        if (
            blob["format"] != "citadel-record-xwing-v2"
            or not blob.get("payload_hex")
            or not blob.get("provider_version")
        ):
            raise ValueError("unrecognized provider record")
        return 2, blob["protected_key"]["key_id"]
    if not blob.get("ciphertext_hex"):
        raise ValueError("unrecognized legacy record")
    return 1, blob["key_id"]


def migrate(db, destination, convert, *, target_format=1, limit=None):
    if limit is not None and limit < 1:
        raise ValueError("limit must be positive")
    updated = conflicts = 0
    last = None
    while True:
        rows = db.execute(
            "SELECT id,revision,blob,aad,context FROM records "
            "WHERE (? IS NULL OR id > ?) ORDER BY id LIMIT 100",
            (last, last),
        ).fetchall()
        if not rows:
            return updated, conflicts
        for last, version, raw, aad, context in rows:
            old = json.loads(raw)
            if identity(old) == (target_format, destination):
                continue
            new = convert(
                last,
                dict(
                    blob=old, aad=aad, context=context, destination_key_id=destination
                ),
            )
            if identity(new) != (target_format, destination):
                raise ValueError("unexpected migration response")
            with db:
                changed = db.execute(
                    "UPDATE records SET blob=?,revision=revision+1 WHERE id=? AND revision=?",
                    (json.dumps(new), last, version),
                ).rowcount
            updated += changed
            conflicts += 1 - changed
            if limit is not None and updated + conflicts >= limit:
                return updated, conflicts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    parser.add_argument("destination")
    parser.add_argument(
        "--tenant-records",
        action="store_true",
        help="migrate v1 or v2 records to a v2 destination",
    )
    parser.add_argument(
        "--limit", type=int, help="maximum conversions attempted this run"
    )
    args = parser.parse_args()
    version = 2 if args.tenant_records else 1
    origin = os.environ["CITADEL_API_URL"].rstrip("/")
    if urlsplit(origin).scheme != "https":
        parser.error("CITADEL_API_URL requires HTTPS")
    token = os.environ["CITADEL_API_KEY"]
    client = build_opener(NoRedirect)

    def convert(record, payload):
        url = origin + f"/api/v{version}/records/" + quote(record, safe="") + "/migrate"
        req = Request(
            url,
            data=json.dumps(payload).encode(),
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
        )
        with client.open(req, timeout=30) as response:
            return json.load(response)

    with sqlite3.connect(args.database) as db:
        updated, conflicts = migrate(
            db, args.destination, convert, target_format=version, limit=args.limit
        )
    print(f"Updated {updated} records, encountered {conflicts} concurrent changes.")
    raise SystemExit(2 if conflicts else 0)
