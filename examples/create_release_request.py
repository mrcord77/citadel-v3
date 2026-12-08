"""Export a request from a trusted SQLite stage, optionally inspecting actual ciphertexts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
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
    parser.add_argument("--inspector", type=Path)
    parser.add_argument("--root-key-file", type=Path)
    parser.add_argument("--key-snapshot", type=Path)
    parser.add_argument("--domain")
    args = parser.parse_args()
    inspect = None
    if args.inspector:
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
    elif any((args.root_key_file, args.key_snapshot, args.domain)):
        parser.error("inspection settings require --inspector")
    with closing(sqlite3.connect(args.database)) as db:
        print(json.dumps(export(db, args.record, args.destination, args.deployment,
                                args.tenant, [args.xwing_witness, args.hqc_witness],
                                args.start, args.end, inspector=inspect, domain=args.domain)))
