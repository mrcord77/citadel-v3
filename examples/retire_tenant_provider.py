"""Retire a guarded provider after scanning a fenced live SQLite store and all registered backup snapshots."""

import argparse
import hashlib
import json
import re
from pathlib import Path
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from migrate_records_sqlite import identity


def scan(db, key, version):
    if db.execute("SELECT type FROM sqlite_master WHERE name='records'").fetchone() != (
        "table",
    ):
        raise ValueError("expected records table")
    if db.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
        raise ValueError("SQLite integrity check failed")
    for record, raw in db.execute("SELECT id,blob FROM records"):
        blob = json.loads(raw)
        fmt, logical_key = identity(blob)
        if fmt == 3:
            raise ValueError("dual-provider retirement requires a two-authority inventory")
        frame = blob["protected_key"] if fmt == 2 else blob
        if (
            not re.fullmatch(r"[a-f0-9]{32}", logical_key)
            or not isinstance(frame["key_version"], int)
            or frame["key_version"] < 1
            or (
                len(frame["ciphertext_hex"]) % 2
                or not re.fullmatch(r"[0-9a-f]+", frame["ciphertext_hex"])
            )
        ):
            raise ValueError("malformed stored key envelope")
        if fmt == 2 and (
            not re.fullmatch(r"xwing-[a-f0-9]{64}", blob["provider_version"])
            or (
                len(blob["payload_hex"]) % 2
                or not re.fullmatch(r"[0-9a-f]+", blob["payload_hex"])
            )
        ):
            raise ValueError("malformed provider record")
        if logical_key == key or blob.get("provider_version") == version:
            raise ValueError(f"record still depends on retirement target: {record!r}")


def retire(inventory, key, version, disable):
    """Inventory and backup hashes come from the trusted operator; external writers must be fenced."""
    if not re.fullmatch(r"[0-9a-f]{32}", key) or not re.fullmatch(
        r"xwing-[0-9a-f]{64}", version
    ):
        raise ValueError("invalid retirement target")
    files = json.loads(inventory.read_text())
    if set(files) != {"live", "backups"} or not isinstance(files["backups"], list):
        raise ValueError(
            "inventory must identify the live database and list every backup"
        )
    with closing(
        sqlite3.connect(
            (inventory.parent / files["live"]).resolve().as_uri() + "?mode=rw", uri=True
        )
    ) as live:
        live.execute("BEGIN IMMEDIATE")
        scan(live, key, version)
        for entry in files["backups"]:
            path = inventory.parent / entry["path"]
            if any(
                Path(str(path) + suffix).exists() for suffix in ("-wal", "-journal")
            ):
                raise ValueError("expected a standalone cold SQLite backup")
            with tempfile.TemporaryDirectory() as tmp:
                snapshot = Path(tmp) / "archive.db"
                digest = hashlib.sha256()
                with path.open("rb") as source, snapshot.open("xb") as output:
                    while chunk := source.read(1024 * 1024):
                        digest.update(chunk)
                        output.write(chunk)
                if digest.hexdigest() != entry["sha256"]:
                    raise ValueError("backup checksum mismatch")
                with closing(
                    sqlite3.connect(snapshot.as_uri() + "?mode=ro", uri=True)
                ) as db:
                    scan(db, key, version)
        disable()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for field in (
        "inventory",
        "logical_key",
        "version",
        "provider_binary",
        "authority",
        "witness",
    ):
        p.add_argument(field)
    a = p.parse_args()
    retire(
        Path(a.inventory),
        a.logical_key,
        a.version,
        lambda: subprocess.run(
            [a.provider_binary, "disable-guarded", a.authority, a.version, a.witness],
            check=True,
        ),
    )
