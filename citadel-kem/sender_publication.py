"""Publish one logical recipient's current public key in an operator-owned directory."""
import argparse
import base64
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import tempfile

SIZES = {"xwing": 1216, "ml-kem-768": 1184, "ml-kem-1024": 1568, "hqc-1-v5.1": 2241}


def identity(algorithm, public):
    if len(public) != SIZES[algorithm]:
        raise ValueError("unexpected public key length")
    return algorithm + "-" + hashlib.sha256(public).hexdigest()


def read_publication(directory):
    record = json.loads((directory / "current.json").read_bytes())
    public = base64.b64decode(record["public_key"], validate=True)
    if record["version"] != identity(record["algorithm"], public):
        raise ValueError("current publication has an invalid key identity")
    return record


def publish(directory, endpoint, algorithm, version, expected):
    # Reject malformed IDs before using one in an HTTP path.
    prefix = algorithm + "-"
    digest = version.removeprefix(prefix)
    if version != prefix + digest or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("invalid version")
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(5)
        stream.connect(str(endpoint))
        stream.sendall(f"GET /v1/kem/{version}/public-key HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode("ascii"))
        with http.client.HTTPResponse(stream) as response:
            response.begin()
            if response.status != 200:
                raise ValueError(f"provider returned HTTP {response.status}")
            public = response.read(SIZES[algorithm] + 1)
    if identity(algorithm, public) != version:
        raise ValueError("provider key differs from approved version")
    publish_verified(directory, algorithm, version, public, expected)


def publish_verified(directory, algorithm, version, public, expected):
    if identity(algorithm, public) != version:
        raise ValueError("public key differs from approved version")
    record = dict(version=version, algorithm=algorithm, public_key=base64.b64encode(public).decode("ascii"))
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            current = read_publication(directory)["version"]
        except FileNotFoundError:
            current = "none"
        if current != expected:
            raise ValueError(f"current version differs from expected ({current})")
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as staged:
            try:
                staged.write((json.dumps(record) + "\n").encode("ascii"))
                staged.flush()
                os.fchmod(staged.fileno(), 0o644)
                os.fsync(staged.fileno())
                os.replace(staged.name, directory / "current.json")
                os.fsync(fd)
            finally:
                Path(staged.name).unlink(missing_ok=True)
    finally:
        os.close(fd)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("socket", type=Path)
    parser.add_argument("algorithm", choices=SIZES)
    parser.add_argument("version", help="independently approved provider version ID")
    parser.add_argument("--expected", required=True, help="current version, or none for initial publication")
    args = parser.parse_args()
    try:
        publish(args.directory, args.socket, args.algorithm, args.version, args.expected)
    except (OSError, ValueError, KeyError, http.client.HTTPException) as error:
        parser.exit(1, f"publication failed: {error}\n")
