"""Retire a guarded provider after scanning a fenced live SQLite store and all registered backup snapshots."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from urllib.parse import quote, urlsplit
from urllib.request import Request, build_opener
from migrate_records_sqlite import NoRedirect, identity


XWING = r"xwing-[0-9a-f]{64}"
HQC = r"hqc-1-v5\.1-[0-9a-f]{64}"


def api_verifier():
    origin = os.environ["CITADEL_API_URL"].rstrip("/")
    endpoint = urlsplit(origin)
    if (
        endpoint.scheme != "https"
        or not endpoint.hostname
        or endpoint.username
        or endpoint.query
        or endpoint.fragment
    ):
        raise ValueError("expected a trusted HTTPS API origin")
    token = os.environ["CITADEL_API_KEY"]
    client = build_opener(NoRedirect)

    def verify(fmt, record, body):
        route = f"/api/v{min(fmt, 2)}/records/{quote(record, safe='')}/decrypt"
        req = Request(
            origin + route,
            data=json.dumps(body).encode(),
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
        )
        with client.open(req, timeout=30) as response:
            result = json.load(response)
            if response.status != 200 or not isinstance(result.get("plaintext"), str):
                raise ValueError("record authentication did not succeed")
            return result

    return verify


def scan(db, key, version, verify=None):
    if db.execute("SELECT type FROM sqlite_master WHERE name='records'").fetchone() != (
        "table",
    ):
        raise ValueError("expected records table")
    if db.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
        raise ValueError("SQLite integrity check failed")
    rows = db.execute(
        "SELECT id,blob,aad,context FROM records"
        if verify
        else "SELECT id,blob,NULL,NULL FROM records"
    )
    for record, raw, aad, context in rows:
        blob = json.loads(raw)
        fmt, logical_key = identity(blob)
        if fmt == 3 and verify is None:
            raise ValueError(
                "dual-provider retirement requires a two-authority inventory"
            )
        frame = blob["protected_key"] if fmt >= 2 else blob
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
        if fmt >= 2 and (
            not re.fullmatch(r"xwing-[a-f0-9]{64}", blob["provider_version"])
            or (
                len(blob["payload_hex"]) % 2
                or not re.fullmatch(r"[0-9a-f]+", blob["payload_hex"])
            )
        ):
            raise ValueError("malformed provider record")
        if fmt == 3 and not re.fullmatch(HQC, blob["hqc_version"]):
            raise ValueError("malformed HQC provider version")
        if logical_key == key or version in (
            blob.get("provider_version"),
            blob.get("hqc_version"),
        ):
            raise ValueError(f"record still depends on retirement target: {record!r}")
        if verify is not None:
            verify(fmt, record, dict(blob=blob, aad=aad, context=context))


def retire(inventory, key, version, disable, *, verify=None):
    """Inventory and backup hashes come from the trusted operator; external writers must be fenced."""
    if not re.fullmatch(r"[0-9a-f]{32}", key) or not re.fullmatch(
        XWING if verify is None else f"(?:{XWING}|{HQC})", version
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
        scan(live, key, version, verify)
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
                    scan(db, key, version, verify)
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
    p.add_argument(
        "--verify-records",
        action="store_true",
        help="authenticate every surviving record using the trusted tenant API; required for HQC",
    )
    a = p.parse_args()
    retire(
        Path(a.inventory),
        a.logical_key,
        a.version,
        lambda: subprocess.run(
            [a.provider_binary, "disable-guarded", a.authority, a.version, a.witness],
            check=True,
        ),
        verify=api_verifier() if a.verify_records else None,
    )
