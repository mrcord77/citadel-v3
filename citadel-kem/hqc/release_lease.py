"""Publish or withdraw a ciphertext lease on the trusted Linux provider witness."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import tempfile


def update(witness, version, digest, lease):
    if not re.fullmatch(r"(?:xwing|ml-kem-768|ml-kem-1024|hqc-1-v5\.1)-[0-9a-f]{64}", version):
        raise ValueError("invalid provider version")
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("invalid ciphertext digest")
    slot = witness / version
    if (
        os.geteuid() != 0
        or not witness.is_absolute()
        or slot.resolve(strict=True) != slot
    ):
        raise ValueError(
            "use a root-controlled absolute witness path as its administrator"
        )
    for ancestor in [slot, *slot.parents]:
        meta = ancestor.stat()
        if meta.st_uid or (meta.st_mode & 0o022 and not meta.st_mode & 0o1000):
            raise ValueError("untrusted witness path")
    with_dir = os.open(slot, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(with_dir, fcntl.LOCK_EX)
        folder = slot / "leases"
        folder.mkdir(mode=0o755, exist_ok=True)
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            metadata = os.fstat(fd)
            if metadata.st_uid or metadata.st_mode & 0o022:
                raise ValueError("untrusted leases directory")
            path = folder / (digest + ".json")
            if lease is None:
                path.unlink(missing_ok=True)
            else:
                with tempfile.NamedTemporaryFile(
                    mode="w", dir=folder, delete=False
                ) as f:
                    temp = Path(f.name)
                    try:
                        json.dump(lease, f)
                        f.flush()
                        os.fchmod(f.fileno(), 0o444)
                        os.fsync(f.fileno())
                        os.replace(temp, path)
                    finally:
                        temp.unlink(missing_ok=True)
            os.fsync(fd)
            os.fsync(with_dir)
        finally:
            os.close(fd)
    finally:
        os.close(with_dir)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("publish", "withdraw"):
        cmd = commands.add_parser(action)
        cmd.add_argument("witness", type=Path)
        cmd.add_argument("version")
        cmd.add_argument("digest")
        if action == "publish":
            cmd.add_argument("start", type=int)
            cmd.add_argument("end", type=int)
            cmd.add_argument("signatures", type=Path, nargs=2)
    args = parser.parse_args()
    lease = None
    if args.action == "publish":
        signatures = [p.read_text().strip() for p in args.signatures]
        if not (0 < args.start < args.end <= args.start + 900) or not all(
            re.fullmatch("[0-9a-f]{6618}", s) for s in signatures
        ):
            parser.error(
                "expected a 1?900 second window and two hex ML-DSA-65 signatures"
            )
        lease = dict(start=args.start, end=args.end, signatures=signatures)
    update(args.witness, args.version, args.digest, lease)
