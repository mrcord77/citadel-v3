#!/usr/bin/env python3
"""Offline ExternalMaster rotation of one fenced Linux local-pilot deployment."""
import argparse
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def decode(data):
    return json.loads(data, object_pairs_hook=unique)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_hash(path):
    with path.open("rb") as f:
        h = hashlib.sha256()
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
        return h.hexdigest()


def trusted_path(value):
    p = Path(value)
    require(p.is_absolute() and p.resolve(strict=True) == p, f"expected canonical absolute path: {p}")
    for folder in p.parents:
        st = folder.stat()
        # A sticky system temporary directory may contain an owner-only pilot.
        require(st.st_uid in (0, os.geteuid()) and
                (not st.st_mode & 0o022 or (st.st_uid == 0 and st.st_mode & stat.S_ISVTX)),
                f"untrusted parent: {folder}")
    return p


def regular(path, private=False):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1,
            f"expected single-link owned regular file: {path}")
    require(not st.st_mode & (0o077 if private else 0o022), f"unsafe permissions: {path}")
    return st


def sync_dir(path):
    with directory_fd(path) as fd:
        os.fsync(fd)


@contextlib.contextmanager
def directory_fd(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield fd
    finally:
        os.close(fd)


def pending_name(path):
    return path.with_name(".citadel-rekey-publish-" + path.name)


def publish(path, source, mode=0o600, resumable=False):
    # Private, same-filesystem temp file. A crash leaves the old or new target.
    if resumable:
        tmp = pending_name(path)
        if tmp.exists():
            regular(tmp, private=True)
            tmp.unlink()  # Partial publication from this transaction.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    else:
        fd, tmp = tempfile.mkstemp(prefix=".citadel-rekey-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            if isinstance(source, bytes):
                out.write(source)
            else:
                with source.open("rb") as inp:
                    shutil.copyfileobj(inp, out)
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
        os.replace(tmp, path)
        sync_dir(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


@contextlib.contextmanager
def exclusive(path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1,
                f"invalid lock: {path}")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def rehash(path, tokens, old, new):
    store = decode(path.read_bytes())
    active = set()
    seen = set()
    for entry in store["keys"]:
        kid = entry["id"]
        require(isinstance(kid, str) and kid not in seen and type(entry["active"]) is bool,
                "invalid credential or duplicate ID")
        seen.add(kid)
        if entry["active"]:
            window = entry.get("validity", {})
            require(isinstance(window, dict) and all(value is None for value in window.values()),
                    f"revoke conditional credential {kid} before rotation and reissue it afterward")
            active.add(kid)
            require(kid in tokens and isinstance(tokens[kid], str) and tokens[kid],
                    f"missing active credential material for {kid}")
            token = tokens[kid].encode()
            require(hmac.compare_digest(hmac.digest(old, token, "sha256").hex(), entry["key_hash"]),
                    f"credential verification failed for {kid}")
            entry["key_hash"] = hmac.digest(new, token, "sha256").hex()
        else:
            # A disabled row is retained for audit and cannot match any digest.
            entry["key_hash"] = ""
    require(set(tokens) == active, "token inventory does not match active credentials")
    return encoded(store)


def load_manifest(path):
    m = decode(path.read_bytes())
    required = {"data_dir", "master", "next_master", "credentials", "backups"}
    require(isinstance(m, dict) and set(m) == required, "unexpected or missing manifest field")
    require(isinstance(m["backups"], list), "backups must list all retained metadata backups")
    for field in required - {"backups"}:
        m[field] = str(trusted_path(m[field]))
    m["backups"] = [str(trusted_path(p)) for p in m["backups"]]
    return m


def inventory(m, resuming):
    data = Path(m["data_dir"])
    keys = trusted_path(data / "keys")
    sources = []
    for p in sorted(keys.iterdir()):
        if resuming and p.name.startswith(".citadel-rekey-publish-"):
            target = keys / p.name.removeprefix(".citadel-rekey-publish-")
            require(target.suffix == ".json" and target.is_file(), f"unexpected pending publication: {p}")
            regular(p, private=True)
            continue
        if p.suffix == ".json":
            trusted_path(p)
            regular(p)
            require(decode(p.read_bytes())["id"] == p.stem, f"metadata filename mismatch: {p}")
            sources.append(("key", p))
        elif p.name != ".revocation-authority":
            raise ValueError(f"unexpected keystore artifact: {p}")
    require(sources, "no key metadata found")
    sources.extend(("backup", Path(p)) for p in m["backups"])
    sources += [("credentials", Path(m["credentials"])), ("master", Path(m["master"]))]
    paths = [p for _, p in sources] + [Path(m["next_master"])]
    require(len(set(paths)) == len(paths), "duplicate or overlapping inventory")
    local = data / "api-keys.json"
    require(not local.exists() or local == Path(m["credentials"]), "ambiguous credential stores")
    for kind, p in sources:
        trusted_path(p)
        regular(p, private=kind == "master")
        if not resuming:
            require(not os.path.lexists(pending_name(p)), f"occupied staging name: {p}")
    regular(Path(m["next_master"]), private=True)
    return sources


def discard_staged_copies(state):
    # Only the helper's private, numbered outputs in coordinator-created
    # batches are disposable. Unexpected names stay fenced for investigation.
    for batch in state.iterdir():
        if not re.fullmatch(r"[0-9a-f]{32}", batch.name):
            continue
        st = batch.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
                and not st.st_mode & 0o077, f"invalid private batch: {batch}")
        for item in batch.iterdir():
            require(item.name.isascii() and item.name.isdecimal()
                    or item.name.startswith(".citadel-rekey-"), f"unexpected batch file: {item}")
            regular(item, private=True)
            item.unlink()
        batch.rmdir()
    sync_dir(state)


def prepare(args, m, state, sources):
    require(args.helper and args.tokens, "prepare requires --helper and --tokens")
    require(not (state / "plan.json").exists(), "already prepared; use commit")
    old = Path(m["master"]).read_bytes()
    new = Path(m["next_master"]).read_bytes()
    require(len(old) == len(new) == 32 and not hmac.compare_digest(old, new),
            "need two distinct 32-byte root keys")
    token_path = trusted_path(args.tokens)
    require(str(token_path) not in {str(p) for _, p in sources} | {m["next_master"]}, "token file overlaps inventory")
    regular(token_path, private=True)
    tokens = decode(token_path.read_bytes())
    require(isinstance(tokens, dict), "token file must map credential IDs to tokens")
    if not state.exists():
        state.mkdir(mode=0o700)
        sync_dir(state.parent)
    # A partial preparation has never published a target. Fresh stage names
    # avoid treating an interrupted helper output as a complete artifact.
    discard_staged_copies(state)
    batch = state / uuid.uuid4().hex
    batch.mkdir(mode=0o700)
    rows = []
    for index, (kind, path) in enumerate(sources):
        before = file_hash(path)
        output = batch / str(index)
        if kind == "credentials":
            publish(output, rehash(path, tokens, old, new))
        elif kind == "master":
            output = Path(m["next_master"])
        else:
            subprocess.run([args.helper, kind, m["master"], m["next_master"], path, output], check=True)
        require(file_hash(path) == before, f"source changed during preparation: {path}")
        rows.append(dict(kind=kind, path=str(path), before=before, after=file_hash(output),
                         stage=None if kind == "master" else str(output.relative_to(state))))
    sync_dir(batch)
    publish(state / "plan.json", encoded(dict(version=1, manifest=m, rows=rows)))
    print("Prepared and fenced", len(rows), "artifacts")


def run(args):
    os.umask(0o077)
    m = load_manifest(args.manifest)
    data = Path(m["data_dir"])
    require(not os.path.lexists(data / ".device-root-v1"), "file-key rotation cannot operate on a device-root keystore")
    state = data / ".external-master-rekey"
    regular(Path(m["next_master"]), private=True)
    receipt = data / (".external-master-receipt-" + file_hash(Path(m["next_master"])))
    with directory_fd(data) as directory, exclusive(data / "live-kek-migration.lock"), exclusive(Path(m["credentials"] + ".lock")):
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        sources = inventory(m, (state / "publishing").is_file())
        if state.exists():
            require(state.resolve() == state and state.is_dir() and state.stat().st_uid == os.geteuid()
                    and not state.stat().st_mode & 0o077, "invalid rekey state directory")
        if args.command == "cancel":
            require(state.is_dir() and not (state / "publishing").exists(),
                    "cancellation requires a preparation that has never started publishing")
            discard_staged_copies(state)
            os.rename(state, data / (".external-master-cancelled-" + uuid.uuid4().hex))
            sync_dir(data)
            print("Preparation cancelled; original inventory remains in service")
            return
        if args.command == "prepare":
            require(not receipt.exists(), "this target master has an existing receipt")
            prepare(args, m, state, sources)
            return
        if args.command == "verify" and not state.exists() and receipt.is_dir():
            plan = decode((receipt / "plan.json").read_bytes())
        else:
            plan = decode((state / "plan.json").read_bytes())
        rows = plan["rows"]
        require(plan["version"] == 1 and plan["manifest"] == m and
                [(r["kind"], Path(r["path"])) for r in rows] == sources,
                "manifest or live inventory changed")
        require(file_hash(Path(m["next_master"])) == rows[-1]["after"], "new custody file changed")
        # Validate the complete set before modifying any target in this invocation.
        for row in rows:
            current = file_hash(Path(row["path"]))
            require(current in (row["before"], row["after"]), f"artifact changed: {row['path']}")
            if args.command == "verify":
                require(current == row["after"], f"rotation incomplete: {row['path']}")
            elif current != row["after"]:
                stage = state / row["stage"] if row["stage"] else Path(m["next_master"])
                require(file_hash(stage) == row["after"], f"candidate changed: {row['path']}")
        if args.command == "verify":
            if state.exists():
                require(not receipt.exists(), "receipt already exists")
                discard_staged_copies(state)
                os.rename(state, receipt)
                sync_dir(data)
            print("Verified declared inventory; startup fence cleared. Receipt:", receipt / "plan.json")
            return
        if not (state / "publishing").exists():
            publish(state / "publishing", b"roll forward only\n")
        changed = 0
        for row in rows:
            path = Path(row["path"])
            if file_hash(path) == row["after"]:
                continue
            if args.limit is not None and changed >= args.limit:
                break
            stage = state / row["stage"] if row["stage"] else Path(m["next_master"])
            publish(path, stage, stat.S_IMODE(path.stat().st_mode) & 0o600, resumable=True)
            require(file_hash(path) == row["after"], f"publication verification failed: {path}")
            changed += 1
        print("Published", changed, "replacements; run verify before starting services")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare", "commit", "verify", "cancel"])
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--helper")
    parser.add_argument("--tokens", type=Path)
    parser.add_argument("--limit", type=int, help="pause commit after this many new replacements")
    args = parser.parse_args()
    require(args.limit is None or args.command == "commit" and args.limit >= 0, "invalid commit limit")
    run(args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        sys.exit(f"offline rekey refused: {exc}")
