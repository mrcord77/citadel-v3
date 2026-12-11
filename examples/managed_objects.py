"""Reference application storing Citadel-encrypted UTF-8 objects in SQLite."""

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
from urllib.parse import urlsplit
from urllib.request import Request, build_opener

from migrate_records_sqlite import NoRedirect


def assign(db, bucket, key):
    if not re.fullmatch(r"[0-9a-f]{32}", key):
        raise ValueError("expected a canonical Citadel key ID")
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS buckets(name TEXT PRIMARY KEY, key_id TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS objects(bucket TEXT, name TEXT, blob TEXT NOT NULL,"
                   " PRIMARY KEY(bucket,name), FOREIGN KEY(bucket) REFERENCES buckets(name))")
        db.execute("INSERT INTO buckets VALUES(?,?) ON CONFLICT(name) DO NOTHING", (bucket, key))
        if assigned_key(db, bucket) != key:
            raise ValueError("bucket already assigned to another key")


def assigned_key(db, bucket):
    row = db.execute("SELECT key_id FROM buckets WHERE name=?", (bucket,)).fetchone()
    if row is None:
        raise KeyError("unknown bucket")
    return row[0]


def object_context(bucket, name, key):
    identity = json.dumps([bucket, name, key], separators=(",", ":"))
    record = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    return record, {"context": "citadel-sqlite-object-v1", "aad": identity}


def put(db, post, bucket, name, plaintext):
    key = assigned_key(db, bucket)
    record, fields = object_context(bucket, name, key)
    blob = post(f"/api/v1/keys/{key}/records/{record}/encrypt", dict(fields, plaintext=plaintext))
    if blob.get("key_id") != key:
        raise ValueError("unexpected encryption key")
    with db:
        db.execute("INSERT INTO objects VALUES(?,?,?)", (bucket, name, json.dumps(blob)))


def get(db, post, bucket, name):
    key = assigned_key(db, bucket)
    record, fields = object_context(bucket, name, key)
    row = db.execute("SELECT blob FROM objects WHERE bucket=? AND name=?", (bucket, name)).fetchone()
    if row is None:
        raise KeyError("unknown object")
    blob = json.loads(row[0])
    if blob.get("key_id") != key:
        raise ValueError("object does not match assigned key")
    return post(f"/api/v1/records/{record}/decrypt", dict(fields, blob=blob))["plaintext"]


def http_client(origin, token, *, loopback_test=False):
    parsed = urlsplit(origin)
    local = loopback_test and parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
    if not parsed.hostname or parsed.username is not None or parsed.password is not None or (
        parsed.path not in ("", "/") or parsed.query or parsed.fragment
    ) or (parsed.scheme != "https" and not local):
        raise ValueError("expected an HTTPS service origin")
    client = build_opener(NoRedirect)
    def post(path, payload):
        request = Request(origin.rstrip("/") + path, data=json.dumps(payload).encode(),
                          headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        with client.open(request, timeout=30) as response:
            return json.load(response)
    return post


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    commands = parser.add_subparsers(dest="command", required=True)
    provision = commands.add_parser("assign")
    provision.add_argument("bucket")
    provision.add_argument("key")
    for operation in ("put", "get"):
        command = commands.add_parser(operation)
        command.add_argument("bucket")
        command.add_argument("name")
    args = parser.parse_args()
    with sqlite3.connect(args.database) as database:
        database.execute("PRAGMA foreign_keys=ON")
        if args.command == "assign":
            assign(database, args.bucket, args.key)
        else:
            api = http_client(os.environ["CITADEL_API_URL"], os.environ["CITADEL_API_KEY"])
            if args.command == "put":
                put(database, api, args.bucket, args.name, sys.stdin.buffer.read().decode("utf-8"))
            else:
                sys.stdout.buffer.write(get(database, api, args.bucket, args.name).encode("utf-8"))

