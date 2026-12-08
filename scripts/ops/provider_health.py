#!/usr/bin/env python3
"""Operator probe of bound provider public keys through the API's local links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time


def trusted_file(path):
    path = path.absolute()
    if path.resolve(strict=True) != path:
        raise ValueError("binding path must contain no symlinks")
    meta = path.stat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid or meta.st_mode & 0o022:
        raise ValueError("binding manifest must be a root-controlled regular file")
    for item in path.parents:
        meta = item.stat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid or (
            meta.st_mode & 0o022 and not meta.st_mode & stat.S_ISVTX
        ):
            raise ValueError("binding ancestors must be controlled by root")
    return path


def probe(bindings, uid):
    results = []
    for binding in bindings:
        for role, target, size, algorithm in (
            ("xwing", binding, 1216, "xwing"),
            ("hqc", binding.get("hqc"), 2241, "hqc-1-v5.1"),
        ):
            if target is None:
                continue
            version = target["version"]
            if not re.fullmatch(re.escape(algorithm) + "-[0-9a-f]{64}", version):
                raise ValueError("invalid provider version")
            path = Path(target["socket"])
            if not path.is_absolute():
                raise ValueError("provider sockets must be absolute")
            started = time.monotonic()
            response = subprocess.run(
                ["/usr/bin/setpriv", f"--reuid={uid}", f"--regid={uid}",
                 "--clear-groups", "curl", "-sS", "--max-time", "5",
                 "--unix-socket", str(path), "--write-out", "%{http_code}",
                 f"http://localhost/v1/kem/{version}/public-key"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=7,
            )
            raw = response.stdout
            valid = (response.returncode == 0 and raw[-3:] == b"200"
                     and len(raw[:-3]) == size
                     and algorithm + "-" + hashlib.sha256(raw[:-3]).hexdigest() == version)
            results.append(dict(domain=binding["domain"], key_id=binding["key_id"],
                                provider=role, transport_ready=valid,
                                public_key_matches_binding=valid,
                                elapsed_ms=1000 * (time.monotonic() - started)))
    if not results:
        raise ValueError("bindings contain no providers")
    return dict(transport_ready=all(r["transport_ready"] for r in results),
                decryption_readiness="requires an authorized record canary",
                providers=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindings", type=Path, required=True)
    parser.add_argument("--client-uid", type=int, default=49052)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(2, "provider diagnostics require the operator root account\n")
    if args.client_uid <= 0:
        parser.error("the API client UID must be unprivileged")
    try:
        bindings = json.loads(trusted_file(args.bindings).read_text())
        report = probe(bindings, args.client_uid)
    except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired) as error:
        print(json.dumps(dict(transport_ready=False, error=str(error))))
        return 2
    print(json.dumps(report))
    return 0 if report["transport_ready"] else 1


if __name__ == "__main__":
    sys.exit(main())
