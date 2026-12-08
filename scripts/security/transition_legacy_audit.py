"""Start a new audit epoch in an offline Linux data directory. See DEPLOYMENT.md."""
import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

LOG = "citadel-audit.jsonl"
GENESIS = hashlib.sha256(b"citadel-audit-genesis").hexdigest()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def verify(cli, directory):
    subprocess.run([cli, "--data-dir", directory, "audit", "verify-chain"],
                   stdout=subprocess.DEVNULL, check=True)


def index_segments(archive, scratch, cli):
    segments = []
    start = 1
    count = 0
    tail = None
    with archive.open("rb") as source, (scratch / LOG).open("wb") as part:
        for number, line in enumerate(source, 1):
            event = json.loads(line)
            if number > start and event.get("sequence") == 0 and event.get("prev_hash") == GENESIS:
                part.flush()
                verify(cli, scratch)
                segments.append(dict(first_line=start, last_line=number-1, tail_sha256=tail))
                part.seek(0)
                part.truncate()
                start = number
            part.write(line)
            tail = hashlib.sha256(line.removesuffix(b"\n")).hexdigest()
            count = number
        part.flush()
        verify(cli, scratch)
    if not segments:
        raise ValueError("expected multiple verified segments; no transition performed")
    segments.append(dict(first_line=start, last_line=count, tail_sha256=tail))
    return segments


def transition(data, store, expected, cli):
    if not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("invalid expected SHA-256")
    log = data / LOG
    package = store / expected
    if data.resolve() == store.resolve() or data.resolve() in store.resolve().parents:
        raise ValueError("use an archive directory outside the application data directory")
    # A stopped single writer is required. flock serializes simultaneous tool invocations.
    fd = os.open(log, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as original:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise ValueError("run as the owner of the regular audit file")
        fcntl.flock(fd, fcntl.LOCK_EX)
        with tempfile.TemporaryDirectory(dir=store) as work, tempfile.TemporaryDirectory(dir=data) as local:
            stage = Path(work) / "package"
            stage.mkdir(mode=0o700)
            scratch = Path(local)
            archive = stage / LOG
            with archive.open("xb") as snapshot:
                shutil.copyfileobj(original, snapshot)
            if digest(archive) != expected:
                raise ValueError("original differs from the supplied snapshot digest")
            segments = index_segments(archive, scratch, cli)
            manifest = stage / "manifest.json"
            manifest.write_text(json.dumps(dict(format=1, archive_sha256=expected, segments=segments),
                                           indent=2) + "\n")
            manifest_hash = digest(manifest)
            marker = dict(timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                          sequence=0, prev_hash=GENESIS, actor="offline-audit-transition",
                          success=True, action={"LegacyAuditTransition": dict(
                              archive_sha256=expected, manifest_sha256=manifest_hash,
                              segments=len(segments))})
            candidate = scratch / LOG
            candidate.write_text(json.dumps(marker, separators=(",", ":")) + "\n")
            os.chmod(candidate, 0o600)
            verify(cli, scratch)
            for item in (archive, manifest, stage, candidate):
                sync(item)
            if package.exists():
                if package.is_symlink() or any((package / p.name).is_symlink() or
                        digest(package / p.name) != digest(p) for p in (archive, manifest)):
                    raise ValueError("existing archive package differs")
            else:
                stage.rename(package)
            sync(store)
            if not os.path.samestat(info, log.lstat()) or digest(log) != expected:
                raise ValueError("audit log changed; keep application offline")
            os.replace(candidate, log)
            sync(data)
    return dict(archive_sha256=expected, manifest_sha256=manifest_hash, segments=len(segments))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("offline_data", type=Path)
    parser.add_argument("archive_store", type=Path)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--cli", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(transition(args.offline_data, args.archive_store,
                                args.expected_sha256, args.cli.resolve())))
