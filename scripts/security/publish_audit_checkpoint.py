#!/usr/bin/env python3
"""Publish one audit observation from a consistent snapshot on a trusted Linux operator host."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile


def observation(raw):
    value = json.loads(raw)
    if (not isinstance(value, dict) or set(value) != {"record_count", "sha256"}
            or type(value["record_count"]) is not int or not 0 < value["record_count"] < 2**64
            or not isinstance(value["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", value["sha256"])):
        raise ValueError("expected a nonempty verified audit prefix")
    return value


def publish(mode, cli, snapshot, destination):
    directory = destination.parent.resolve(strict=True)
    if directory.is_relative_to(snapshot.resolve(strict=True)):
        raise ValueError("select independently retained storage outside the service data directory")
    anchor = directory / destination.name
    # Serializes all cooperating publishers to this directory without replacing the locked inode.
    lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        args = [str(cli), "--data-dir", str(snapshot), "--output", "json", "audit", "verify-chain"]
        previous = None
        if mode == "init":
            if os.path.lexists(anchor):
                raise ValueError("checkpoint already exists")
        else:
            # A lost observation must not silently establish a new trust baseline.
            fd = os.open(anchor, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError("checkpoint is not a regular file")
                raw = source.read(1025)
                if len(raw) > 1024:
                    raise ValueError("checkpoint exceeds 1024 bytes")
                previous = observation(raw)
            args.extend(["--checkpoint-count", str(previous["record_count"]),
                         "--checkpoint-sha256", previous["sha256"]])
        result = subprocess.run(args, stdout=subprocess.PIPE, check=True)
        current = observation(result.stdout)
        if current == previous:
            os.fsync(lock)
            return current
        # Synchronize the body before publication and the directory before acknowledgement.
        fd, name = tempfile.mkstemp(dir=directory, prefix=".audit-prefix-")
        path = Path(name)
        try:
            with os.fdopen(fd, "wb") as file:
                file.write((json.dumps(current, separators=(",", ":")) + "\n").encode())
                file.flush()
                os.fsync(file.fileno())
            if mode == "init":
                os.link(path, anchor)
            else:
                os.replace(path, anchor)
            path.unlink(missing_ok=True)
            os.fsync(lock)
        finally:
            path.unlink(missing_ok=True)
        return current
    finally:
        os.close(lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("init", "advance"))
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--snapshot", required=True, type=Path)
    parser.add_argument("--checkpoint", required=True, type=Path)
    args = parser.parse_args()
    try:
        value = publish(args.mode, args.cli.resolve(strict=True), args.snapshot, args.checkpoint)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Audit checkpoint publication failed: {error}\n")
    print(json.dumps(value))


if __name__ == "__main__":
    main()