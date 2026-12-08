"""Export a request from a trusted SQLite stage, optionally inspecting actual ciphertexts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import sqlite3
import stat
import subprocess
import tempfile
import time
from contextlib import closing


def canonical_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode()).hexdigest()


def trusted_executable(path):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("absolute independently controlled inspector required")
    for item in (path, *path.parents):
        info = item.stat()
        if info.st_uid or (info.st_mode & 0o022 and not (
            stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX
        )):
            raise ValueError("inspector path must be independently root-controlled")
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError("inspector must be executable")



def read_line(fd, deadline, limit):
    line = bytearray()
    while len(line) <= limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise TimeoutError("custody approval relay deadline")
        byte = os.read(fd, 1)
        if not byte:
            raise ValueError("custody approval stream closed")
        if byte == b"\n":
            return bytes(line)
        line.extend(byte)
    raise ValueError("oversize custody approval line")


def write_stream(fd, data, deadline):
    while data:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([], [fd], [], remaining)[1]:
            raise TimeoutError("custody approval relay deadline")
        # At most PIPE_BUF bytes after writable readiness keeps pipe writes bounded.
        count = os.write(fd, data[:4096])
        if not count:
            raise ValueError("custody approval output closed")
        data = data[count:]


def relay_inspection(command, payload, environment, custody_input_fd, custody_output_fd):
    """Relay public challenge and operator responses without issuing approval."""
    deadline = time.monotonic() + 315
    # The catalog input has its own private file, independent of the response pipe.
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".json") as trusted:
        json.dump(payload, trusted)
        trusted.flush()
        os.fsync(trusted.fileno())
        with subprocess.Popen(
            [*command, trusted.name], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=environment,
        ) as process:
            try:
                challenge = read_line(process.stdout.fileno(), deadline, 2048)
                prefix = b"CITADEL_CUSTODY_CHALLENGE "
                if not challenge.startswith(prefix):
                    raise ValueError("expected existing external custody challenge")
                parsed = json.loads(challenge[len(prefix):])
                if not isinstance(parsed, dict):
                    raise ValueError("invalid custody challenge")
                # The existing offline signer validates the independently approved
                # deployment and proposal. The relay grants no approval itself.
                write_stream(custody_output_fd, challenge + b"\n", deadline)
                for _ in range(2):
                    response = read_line(custody_input_fd, deadline, 6618)
                    if not re.fullmatch(b"[0-9a-f]{6618}", response):
                        raise ValueError("malformed custody approval signature")
                    write_stream(process.stdin.fileno(), response + b"\n", deadline)
                process.stdin.close()
                process.stdin = None
                stdout, stderr = process.communicate(timeout=max(0.01, deadline-time.monotonic()))
                if process.returncode:
                    raise subprocess.CalledProcessError(process.returncode, command, stdout, stderr)
                return json.loads(stdout)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)


def inspect_api(binary, data_dir, payload, *, custody_input_fd=None, custody_output_fd=None):
    """Use the existing custody identity and bindings through the local API CLI."""
    trusted_executable(binary)
    if (not data_dir.is_absolute() or data_dir.resolve(strict=True) != data_dir
            or not data_dir.is_dir()):
        raise ValueError("absolute existing custody data directory required")
    environment = dict(os.environ, CITADEL_DATA_DIR=str(data_dir), RUST_LOG="off")
    command = [str(binary), "--inspect-record"]
    if custody_input_fd is not None or custody_output_fd is not None:
        if (custody_input_fd is None or custody_output_fd is None
                or custody_input_fd < 0 or custody_output_fd < 0
                or custody_input_fd == custody_output_fd or custody_output_fd == 1):
            raise ValueError("separate custody input and output descriptors required")
        os.fstat(custody_input_fd)
        os.fstat(custody_output_fd)
        return relay_inspection(command, payload, environment,
                                custody_input_fd, custody_output_fd)
    result = subprocess.run(
        command, input=json.dumps(payload), check=True, capture_output=True,
        text=True, timeout=30, env=environment,
    )
    return json.loads(result.stdout)


def export(db, record, destination, deployment, tenant, witnesses, start, end,
           *, inspector=None, domain=None):
    if not re.fullmatch("[0-9a-f]{64}", deployment) or not all(
        re.fullmatch("[0-9a-f]{64}", witness) for witness in witnesses
    ):
        raise ValueError("canonical deployment and witness IDs required")
    if not (0 < start < end <= start + 900):
        raise ValueError("release window must be 1 to 900 seconds")
    db.execute("BEGIN")
    try:
        row = db.execute(
            "SELECT revision,blob,aad,context FROM records WHERE id=?", (record,)
        ).fetchone()
        pending = db.execute(
            "SELECT revision,destination,candidate,targets FROM citadel_migration_stage WHERE record_id=?",
            (record,),
        ).fetchone()
        if row is None or pending is None or pending[:2] != (row[0], destination):
            raise ValueError("prepare the current source revision and destination first")
        source_hash = hashlib.sha256(row[1].encode()).hexdigest()
        candidate = json.loads(pending[2])
        ordered = []
        for kind, witness in zip(("xwing", "hqc"), witnesses):
            target = json.loads(pending[3])[kind]
            prefix = "xwing-" if kind == "xwing" else "hqc-1-v5.1-"
            if not re.fullmatch(re.escape(prefix) + "[0-9a-f]{64}", target["version"]):
                raise ValueError("invalid provider version")
            if not re.fullmatch("[0-9a-f]{64}", target["sha256"]):
                raise ValueError("invalid provider digest")
            ordered.append(dict(witness=witness, **target))
        result = dict(
            format="citadel-release-request-v1", deployment=deployment, tenant=tenant,
            object_id=record, revision=row[0], source_sha256=source_hash,
            operation="record-migrate", destination=destination, start=start, end=end,
            targets=ordered, target_evidence="api-reported",
        )
        if inspector is not None:
            if not domain:
                raise ValueError("independently trusted destination domain required")
            expected = dict(deployment=deployment, tenant=tenant, object_id=record,
                            revision=row[0], source_sha256=source_hash,
                            destination_key_id=destination,
                            candidate_sha256=canonical_hash(candidate))
            inspected = inspector(dict(
                deployment=deployment, tenant=tenant, record_id=record, revision=row[0],
                source_sha256=source_hash, destination_key_id=destination, domain=domain,
                aad=row[2], context=row[3], candidate=candidate,
            ))
            if inspected.get("verification") != "authenticated-candidate-components-v1":
                raise ValueError("inspector did not authenticate candidate components")
            if any(inspected.get(k) != v for k, v in expected.items()):
                raise ValueError("inspector returned a different request or candidate")
            targets = inspected.get("targets")
            if not isinstance(targets, list) or len(targets) != 2:
                raise ValueError("inspector must return both actual component targets")
            actual = []
            for target, prior, version_key in zip(
                targets, ordered, ("provider_version", "hqc_version")
            ):
                if target.get("version") != candidate.get(version_key):
                    raise ValueError("inspected version differs from candidate")
                if target.get("version") != prior["version"]:
                    raise ValueError("catalog version differs from inspected candidate")
                if not re.fullmatch("[0-9a-f]{64}", target.get("sha256", "")):
                    raise ValueError("invalid inspected ciphertext digest")
                if target["sha256"] != prior["sha256"]:
                    raise ValueError("API receipt differs from actual candidate ciphertext")
                actual.append(dict(witness=prior["witness"], version=target["version"],
                                   sha256=target["sha256"]))
            result.update(targets=actual, candidate_sha256=expected["candidate_sha256"],
                          target_evidence=inspected["verification"])
        return result
    finally:
        db.rollback()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("database", "record", "destination", "deployment", "tenant",
                  "xwing_witness", "hqc_witness"):
        parser.add_argument(field)
    parser.add_argument("start", type=int)
    parser.add_argument("end", type=int)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--inspector", type=Path)
    modes.add_argument("--api-inspector", type=Path)
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--custody-input-fd", type=int)
    parser.add_argument("--custody-output-fd", type=int)
    parser.add_argument("--root-key-file", type=Path)
    parser.add_argument("--key-snapshot", type=Path)
    parser.add_argument("--domain")
    args = parser.parse_args()
    inspect = None
    if args.custody_input_fd is not None or args.custody_output_fd is not None:
        if (not args.api_inspector or args.custody_input_fd is None
                or args.custody_output_fd is None):
            parser.error("custody relay requires --api-inspector and both custody descriptors")
    if args.api_inspector:
        if not all((args.data_dir, args.domain)):
            parser.error("--api-inspector requires --data-dir and --domain")
        if args.root_key_file or args.key_snapshot:
            parser.error("--api-inspector uses its existing custody configuration")
        trusted_executable(args.api_inspector)

        def inspect(payload):
            return inspect_api(args.api_inspector, args.data_dir, payload,
                               custody_input_fd=args.custody_input_fd,
                               custody_output_fd=args.custody_output_fd)
    elif args.inspector:
        if args.data_dir:
            parser.error("--data-dir requires --api-inspector")
        if not all((args.root_key_file, args.key_snapshot, args.domain)):
            parser.error("--inspector requires --root-key-file, --key-snapshot and --domain")
        trusted_executable(args.inspector)

        def inspect(payload):
            result = subprocess.run(
                [str(args.inspector), str(args.root_key_file), str(args.key_snapshot)],
                input=json.dumps(payload), check=True, capture_output=True,
                text=True, timeout=30,
            )
            return json.loads(result.stdout)
    elif any((args.root_key_file, args.key_snapshot, args.domain, args.data_dir)):
        parser.error("inspection settings require --inspector or --api-inspector")
    with closing(sqlite3.connect(args.database)) as db:
        print(json.dumps(export(db, args.record, args.destination, args.deployment,
                                args.tenant, [args.xwing_witness, args.hqc_witness],
                                args.start, args.end, inspector=inspect, domain=args.domain)))
