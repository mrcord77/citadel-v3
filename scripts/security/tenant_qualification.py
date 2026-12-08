"""Guarded recovery, live migration and release-capacity exercises on synthetic records."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import hashlib
import json
import math
import multiprocessing
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time
from replica_revocation import request, server

# VM image places the same examples next to this file.
if __file__.startswith("/") and len(Path(__file__).resolve().parents) > 2:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples"))
from migrate_records_sqlite import migrate
from retire_tenant_provider import retire


def qualify(root, witness, kem, port, post, rows, readers, writers, originals, admin):
    source, other, dest = rows
    key = dest["key_id"]
    token = post(
        "/api/auth/keys",
        dict(
            name="migration",
            scopes=["record-read", "record-write"],
            allowed_domains=[source["domain"]],
        ),
        expected=201,
    )["api_key"]
    assoc = dict(aad="customer", context="billing")

    def convert(record, payload):
        return post(f"/api/v2/records/{record}/migrate", payload, token)

    sample = dict(assoc, blob=originals[0], destination_key_id=key)
    for cred in (readers[0], writers[0]):
        post("/api/v2/records/invoice/migrate", sample, cred, 403)
    post(
        "/api/v2/records/invoice/migrate",
        dict(sample, destination_key_id=other["key_id"]),
        admin,
        403,
    )
    dbpath = root / "live.sqlite"
    archive = root / "archive.sqlite"
    inv = root / "inventory.json"
    expected = {}

    def register():
        inv.write_text(
            json.dumps(
                dict(
                    live=dbpath.name,
                    backups=[
                        dict(
                            path=archive.name,
                            sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                        )
                    ],
                )
            )
        )

    def attempt():
        return retire(
            inv,
            source["key_id"],
            source["version"],
            lambda: subprocess.run(
                [kem, "disable-guarded", root / "A", source["version"], witness],
                check=True,
            ),
        )

    def blocked():
        try:
            attempt()
        except ValueError:
            return
        raise AssertionError("premature retirement")

    with closing(sqlite3.connect(dbpath)) as db:
        db.execute(
            "CREATE TABLE records(id TEXT PRIMARY KEY,revision INTEGER,blob TEXT,aad TEXT,context TEXT)"
        )

        def write(record, text, v):
            return post(
                f"/api/v{v}/keys/{source['key_id']}/records/{record}/encrypt",
                dict(assoc, plaintext=text),
                writers[0],
            )

        for record, v in (("a", 1), ("b", 2), ("c", 2)):
            expected[record] = record + "\x00initial"
            blob = write(record, expected[record], v)
            db.execute(
                "INSERT INTO records VALUES(?,0,?,?,?)",
                (record, json.dumps(blob), *assoc.values()),
            )
        db.commit()
        with closing(sqlite3.connect(archive)) as bak:
            db.backup(bak)
        register()
        blocked()

    def interrupted():
        with closing(sqlite3.connect(dbpath)) as db:

            def call(record, body):
                new = convert(record, body)
                if record == "b":
                    os._exit(73)
                return new

            migrate(db, key, call, target_format=2)

    child = multiprocessing.get_context("fork").Process(target=interrupted)
    child.start()
    child.join(45)
    if child.is_alive():
        child.kill()
        child.join()
    assert child.exitcode == 73
    with closing(sqlite3.connect(dbpath)) as db:
        assert list(db.execute("SELECT revision FROM records ORDER BY id")) == [
            (1,),
            (0,),
            (0,),
        ]

        def conflict(record, body):
            new = convert(record, body)
            expected[record] = "concurrent edit"
            latest = write(record, expected[record], 2)
            with closing(sqlite3.connect(dbpath)) as edit:
                edit.execute(
                    "UPDATE records SET revision=revision+1,blob=? WHERE id=?",
                    (json.dumps(latest), record),
                )
                edit.commit()
            return new

        assert migrate(db, key, conflict, target_format=2, limit=1) == (0, 1)
        assert migrate(db, key, convert, target_format=2) == (2, 0)
        assert migrate(db, key, convert, target_format=2) == (0, 0)
        blocked()  # Old registered backup still depends on the retired provider.
    with closing(sqlite3.connect(archive)) as bak:
        assert migrate(bak, key, convert, target_format=2) == (3, 0)
    blocked()  # The old inventory hash cannot authorize a changed backup.
    register()
    attempt()
    for path in (dbpath, archive):
        with closing(sqlite3.connect(path)) as db:
            for record, raw in db.execute("SELECT id,blob FROM records ORDER BY id"):
                body = dict(assoc, blob=json.loads(raw))
                value = post(f"/api/v2/records/{record}/decrypt", body, readers[0])
                assert value["plaintext"] == (
                    expected[record] if path == dbpath else record + "\x00initial"
                )
    print(
        "PASS mixed v1/v2 migration; killed batch resumed; edit survived; cross-domain and scope denials; retirement blocked by live row, backup and changed digest; exact live and archive reads after source provider disable",
        flush=True,
    )
    if os.environ.get("CITADEL_QUAL_METRICS"):
        measure(port, body, record, readers[0], value["plaintext"])


def measure(port, body, record, token, expected):
    sessions = []

    def one(_):
        start = time.monotonic()
        code, res = request(
            port, "POST", f"/api/v2/records/{record}/decrypt", token, body
        )
        if code != 200:
            raise RuntimeError(f"capacity read returned HTTP {code}")
        if res != {"plaintext": expected}:
            raise ValueError("capacity read returned unexpected plaintext")
        return (time.monotonic() - start) * 1000

    duration = float(os.environ.get("CITADEL_QUAL_SECONDS", "0"))
    if not 0 <= duration <= 300:
        raise ValueError("invalid qualification window")
    for c in (1, 4, 4, 1, 1, 4):
        start = time.monotonic()
        with ThreadPoolExecutor(max_workers=c) as pool:
            if duration:

                def worker(_):
                    samples = []
                    while time.monotonic() - start < duration:
                        samples.append(one(None))
                    return samples

                lat = [v for samples in pool.map(worker, range(c)) for v in samples]
            else:
                lat = list(pool.map(one, range(24)))
        elapsed = time.monotonic() - start
        sessions.append(
            dict(
                concurrency=c,
                requests=len(lat),
                elapsed_seconds=elapsed,
                latencies_ms=lat,
                p95_ms=sorted(lat)[math.ceil(0.95 * len(lat)) - 1],
                decrypts_per_second=len(lat) / elapsed,
            )
        )
    Path(os.environ["CITADEL_QUAL_METRICS"]).write_text(json.dumps(sessions, indent=2))


def restore(root, witness, kem, serve_provider, cold):
    blobs, rows, env, wrapper, data, readers, assoc, message = cold
    # Simulate restoring the old authority for A. The witness retains its acknowledged disable.
    stale = root / "stale"
    live = root / "A" / rows[0]["version"]
    live.rename(root / "terminal")
    shutil.copytree(stale, live)
    with ExitStack() as resources:
        for label, uid in (("A", 49051), ("B", 49053)):
            resources.enter_context(serve_provider(kem, root / label, uid, witness))
        port = resources.enter_context(server(wrapper, data, env))

        def read(i, status):
            code, body = request(
                port,
                "POST",
                "/api/v2/records/invoice/decrypt",
                readers[i],
                dict(assoc, blob=blobs[i]),
            )
            assert code == status and (
                body == {"plaintext": message}
                if code == 200
                else "plaintext" not in body
            )

        read(0, 503)
        read(1, 200)
        original = witness / "witness-id"
        original.rename(witness / "saved-id")
        read(0, 503)
        read(1, 503)
        subprocess.run([kem, "init-witness", witness], check=True)
        read(1, 503)  # A different witness identity is rejected.
        (witness / "saved-id").replace(original)
        read(0, 503)
        read(1, 200)
    print(
        "PASS fresh provider processes and API; stale active local authority rejected for A; B exact; absent and wrong witness both denied; returning current witness restored only B",
        flush=True,
    )
