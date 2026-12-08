"""Protect/restore a cold KEK metadata file through a separate dual-provider Citadel recovery service."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
from urllib.parse import urlsplit
from urllib.request import Request, build_opener

from export_wrapping_inventory import live_pins
from migrate_records_sqlite import DUAL_FORMAT, NoRedirect

CHUNK = 96 * 1024


def metadata_id(raw):
    row = json.loads(raw)
    if (
        row["key_type"] != "KeyEncrypting"
        or not re.fullmatch("[0-9a-f]{32}", row["id"])
        or not row["versions"]
    ):
        raise ValueError("expected a Citadel KEK file")
    if not all(
        live_pins(v["secret_key_hex"])
        or v["secret_key_hex"].startswith(("ckw:", "enc:"))
        or v["secret_key_hex"] == "DESTROYED"
        for v in row["versions"]
    ):
        raise ValueError(
            "only previously protected KEK material can enter this archive"
        )
    return row["id"]


def record(archive, index):
    return f"{archive['archive_id']}-{index}", dict(
        aad=f"{archive['source_key']}:{archive['count']}",
        context="citadel-kek-recovery-v1",
    )


def protect(raw, keeper, call):
    source = metadata_id(raw)
    if not re.fullmatch("[0-9a-f]{32}", keeper) or source == keeper:
        raise ValueError("invalid recovery key")
    archive = dict(
        format="citadel-kek-recovery-v1",
        archive_id=secrets.token_hex(16),
        source_key=source,
        recovery_key=keeper,
        count=(len(raw) + CHUNK - 1) // CHUNK,
        chunks=[],
    )
    for index, start in enumerate(range(0, len(raw), CHUNK)):
        rid, fields = record(archive, index)
        payload = base64.b64encode(raw[start : start + CHUNK]).decode()
        blob = call(
            f"/api/v2/keys/{keeper}/records/{rid}/encrypt",
            dict(fields, plaintext=payload),
        )
        if (
            blob.get("format") != DUAL_FORMAT
            or blob["protected_key"]["key_id"] != keeper
        ):
            raise ValueError("recovery key did not enforce dual protection")
        archive["chunks"].append(blob)
    if recover(archive, call) != raw:
        raise ValueError("archive readback mismatch")
    return archive


def recover(archive, call):
    if (
        archive["format"] != "citadel-kek-recovery-v1"
        or not archive["chunks"]
        or type(archive["count"]) is not int
        or archive["count"] != len(archive["chunks"])
        or not all(
            re.fullmatch("[a-f0-9]{32}", archive[name])
            for name in ("archive_id", "source_key", "recovery_key")
        )
    ):
        raise ValueError("invalid recovery archive")
    raw = bytearray()
    for index, blob in enumerate(archive["chunks"]):
        if (
            blob["format"] != DUAL_FORMAT
            or blob["protected_key"]["key_id"] != archive["recovery_key"]
        ):
            raise ValueError("unexpected recovery envelope")
        rid, fields = record(archive, index)
        result = call(f"/api/v2/records/{rid}/decrypt", dict(fields, blob=blob))
        raw.extend(base64.b64decode(result["plaintext"], validate=True))
    if metadata_id(raw) != archive["source_key"]:
        raise ValueError("recovered the wrong key")
    return bytes(raw)


def publish(path, content):
    # Create a complete, durable file without replacing existing recovery material.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
    try:
        with tmp.open("wb") as out:
            out.write(content)
            out.flush()
            os.fsync(out.fileno())
        os.link(tmp, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        tmp.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="op", required=True)
    protect_args = sub.add_parser("protect")
    protect_args.add_argument("recovery_key")
    restore_args = sub.add_parser("restore")
    restore_args.add_argument("trusted_sha256")
    for cmd in (protect_args, restore_args):
        cmd.add_argument("source", type=Path)
        cmd.add_argument("destination", type=Path)
    args = parser.parse_args()
    origin = os.environ["CITADEL_API_URL"].rstrip("/")
    parts = urlsplit(origin)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.query
        or parts.fragment
        or parts.path
    ):
        raise ValueError("expected trusted HTTPS recovery origin")
    token = os.environ["CITADEL_API_KEY"]
    client = build_opener(NoRedirect)

    def call(path, body):
        req = Request(
            origin + path,
            data=json.dumps(body).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + token,
            },
        )
        with client.open(req, timeout=30) as res:
            return json.load(res)

    raw = args.source.read_bytes()
    if args.op == "protect":
        encoded = json.dumps(
            protect(raw, args.recovery_key, call), separators=(",", ":")
        ).encode()
        publish(args.destination, encoded)
        print(hashlib.sha256(encoded).hexdigest())
    else:
        if hashlib.sha256(raw).hexdigest() != args.trusted_sha256:
            raise ValueError("cold archive checksum mismatch")
        publish(args.destination, recover(json.loads(raw), call))


if __name__ == "__main__":
    main()
