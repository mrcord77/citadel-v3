"""Publish one provider lease from two independently approved business receipts."""

import argparse
import json
import os
from pathlib import Path
import stat
import subprocess

from release_lease import update


def trusted(path, executable=False):
    """Use operator-owned inputs outside the application administrator's paths."""
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("absolute operator-controlled path required")
    for item in (path, *path.parents):
        info = item.stat()
        if info.st_uid != 0 or (info.st_mode & 0o022 and not (stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX)):
            raise ValueError("request, verifier and pins must be root-controlled")
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("regular operator file required")
    if executable and not os.access(path, os.X_OK):
        raise ValueError("executable verifier required")


def publish(verifier, approved, witness, index, receipts):
    if os.geteuid() != 0:
        raise ValueError("run as the independent provider administrator")
    trusted(verifier, executable=True)
    trusted(approved)
    request = json.loads(approved.read_text())
    target = request["targets"][index]
    if (witness / "witness-id").read_text() != target["witness"]:
        raise ValueError("approved request names a different witness")
    pins = witness / target["version"] / "release-keys.json"
    trusted(pins)
    result = subprocess.run(
        [str(verifier), "verify", str(approved), str(pins), *map(str, receipts)],
        check=True, capture_output=True, text=True, timeout=30,
    )
    targets = json.loads(result.stdout)
    if targets[index]["witness"] != target["witness"]:
        raise ValueError("verified target mismatch")
    verified = targets[index]
    update(witness, verified["version"], verified["sha256"], verified["lease"])
    return {"state": "published", "request": str(approved), "target": index,
            "version": verified["version"], "sha256": verified["sha256"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verifier", type=Path)
    parser.add_argument("approved_request", type=Path)
    parser.add_argument("witness", type=Path)
    parser.add_argument("target", type=int, choices=(0, 1))
    parser.add_argument("receipts", type=Path, nargs=2)
    args = parser.parse_args()
    print(json.dumps(publish(args.verifier, args.approved_request, args.witness,
                             args.target, args.receipts)))
