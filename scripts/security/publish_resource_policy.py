#!/usr/bin/env python3
"""Publish a native policy and its separately retained current checkpoint on Linux."""
import argparse
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import subprocess


def unique_fields(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate JSON field")
    return value


def read_file(path, maximum):
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
            raise ValueError("operator input must be a regular file without group/other write access")
        data = source.read(maximum + 1)
        if len(data) > maximum:
            raise ValueError("operator input exceeds byte limit")
        return data, info


def observation(raw):
    value = json.loads(raw, object_pairs_hook=unique_fields)
    if (not isinstance(value, dict) or set(value) != {"revision", "sha256"}
            or type(value["revision"]) is not int or not 0 < value["revision"] < 2**64
            or not isinstance(value["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", value["sha256"])):
        raise ValueError("invalid current policy checkpoint")
    return value


def atomic_publish(path, body, group, initialize=False):
    directory = path.parent
    descriptor, name = tempfile.mkstemp(dir=directory, prefix=".resource-policy-")
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as output:
            if group is not None:
                os.fchown(output.fileno(), -1, group)
                os.fchmod(output.fileno(), 0o640)
            output.write(body)
            output.flush()
            os.fsync(output.fileno())
        if initialize:
            os.link(temporary, path)
        else:
            os.replace(temporary, path)
        temporary.unlink(missing_ok=True)
        descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        temporary.unlink(missing_ok=True)


def publish(mode, api, candidate, destination, checkpoint, data_dir, reader_group=None, policy_kind="resource"):
    if mode not in ("init", "advance") or (reader_group is not None and mode != "init"):
        raise ValueError("select the reader group during initialization")
    store = data_dir.resolve(strict=True)
    policy = destination.parent.resolve(strict=True) / destination.name
    anchor = checkpoint.parent.resolve(strict=True) / checkpoint.name
    if (policy == anchor or policy.is_relative_to(store) or anchor.is_relative_to(store)
            or any(parent.resolve().is_relative_to(store) for parent in checkpoint.parents)):

        raise ValueError("retain policy and checkpoint outside the keystore under distinct names")
    for directory in {policy.parent, anchor.parent}:
        if directory.stat().st_mode & 0o022:
            raise ValueError("operator publication directory writable by group or others")
    body, _ = read_file(candidate, 1024 * 1024)
    if policy_kind not in ("resource", "key-handle"):
        raise ValueError("unknown native policy kind")
    flag = "--validate-resource-policy" if policy_kind == "resource" else "--validate-key-handle-policy"
    verified = subprocess.run([str(api), flag, str(candidate)],
                              capture_output=True, check=True, timeout=15)
    current = observation(verified.stdout)
    if current["sha256"] != hashlib.sha256(body).hexdigest():
        raise ValueError("candidate changed during native validation")
    lock = os.open(anchor.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        group = None
        if mode == "init":
            if os.path.lexists(anchor):
                raise ValueError("current policy checkpoint already exists")
            if reader_group is not None:
                group = int(reader_group) if reader_group.isascii() and reader_group.isdecimal() else grp.getgrnam(reader_group).gr_gid
                if not 0 <= group < 2**32 - 1:
                    raise ValueError("invalid Linux reader group")
        else:
            raw, info = read_file(anchor, 1024)
            previous = observation(raw)
            if current["revision"] < previous["revision"] or (current["revision"] == previous["revision"] and current != previous):
                raise ValueError("policy checkpoint rollback or same-revision mutation")
            if info.st_mode & stat.S_IRGRP:
                group = info.st_gid
        # First retain the new authority. A crash before the matching policy
        # leaves consumers closed until an identical retry finishes publication.
        atomic_publish(anchor, (json.dumps(current, separators=(",", ":")) + "\n").encode(), group, mode == "init")
        atomic_publish(policy, body, group)
        return current
    finally:
        os.close(lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("init", "advance"))
    parser.add_argument("--api", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--checkpoint", required=True, type=Path)
    parser.add_argument("--data-dir", required=True, type=Path)
    parser.add_argument("--reader-group")
    parser.add_argument("--policy-kind", choices=("resource", "key-handle"), default="resource")
    args = parser.parse_args()
    try:
        print(json.dumps(publish(args.mode, args.api.resolve(strict=True), args.candidate, args.policy, args.checkpoint, args.data_dir, args.reader_group, args.policy_kind)))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Resource policy publication failed: {error}\n")


if __name__ == "__main__":
    main()
