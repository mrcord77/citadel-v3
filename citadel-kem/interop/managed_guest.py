"""Run inside the disposable managed-provisioning QEMU guest, across two boots."""
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

import check

STORE = Path("/store")
SERVER = "/bin/service"
CLIENT = "/client"
PROBE = "/managed-probe"
ALGORITHMS = ("xwing", "ml-kem-768", "ml-kem-1024")
STAGES = ("intent", "credential", "enrolled", "started", "verified", "published", "complete")
check.SERVER = SERVER


def command(root, name, algorithm, expected):
    return [sys.executable, "/managed_provision.py", str(root), name, algorithm,
            "--provider", SERVER, "--client", PROBE, "--runtime-uid", str(check.RUNTIME),
            "--application-uid", str(check.APPLICATION), "--expected", expected]


def invoke(args, expected_status=0):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != expected_status:
        # Production commands do not emit credentials or message keys.
        raise AssertionError((args[:3], result.returncode, result.stderr[-1500:]))
    return result


def selected(root):
    entry = root / "publication" / "current.json"
    record = json.loads(subprocess.check_output(check.as_uid(check.APPLICATION, "cat", str(entry))))
    public = base64.b64decode(record["public_key"], validate=True)
    assert record["version"] == record["algorithm"] + "-" + hashlib.sha256(public).hexdigest()
    return record["version"], public


def round_trip(root, operation, fixture, *, create=False):
    version, public = selected(root)
    if create:
        fixture.mkdir(mode=0o700, exist_ok=True)
        (fixture / "public").write_bytes(public)
        invoke([CLIENT, root.name, str(fixture)])
    secret = check.request(root / "operations" / operation / "socket", version, "decapsulate",
                           (fixture / "ciphertext").read_bytes())
    (fixture / "recipient-secret").write_bytes(secret)
    invoke([CLIENT, "open", str(fixture)])
    return version


def interrupted(root, algorithm, expected, stage):
    driver = """
import fcntl, json, os, sys
import managed_provision as m
stage, root, algorithm, expected, provider, client, runtime, application = sys.argv[1:]
def cut(label):
    if label != stage:
        return
    if stage == 'verified':
        op = Path(root) / 'operations' / 'replace'
        version = json.loads((op / 'operation.json').read_bytes())['version']
        fd = os.open(op / 'authority' / version, os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise AssertionError('retirement was not fenced during verification')
        finally:
            os.close(fd)
    os._exit(77)
m.checkpoint = cut
from pathlib import Path
m.run(Path(root), 'replace', algorithm, provider, client, int(runtime), int(application), expected)
"""
    invoke([sys.executable, "-c", driver, stage, str(root), algorithm, expected, SERVER,
            PROBE, str(check.RUNTIME), str(check.APPLICATION)], 77)


def prepare(root):
    root.mkdir(mode=0o755)
    algorithm = root.name
    old_dir = root / "operations" / "initial"
    new_dir = root / "operations" / "replace"
    initial_command = command(root, "initial", algorithm, "none")
    callers = [subprocess.Popen(initial_command, stdout=subprocess.DEVNULL) for _ in range(2)]
    assert [process.wait(timeout=180) for process in callers] == [0, 0]
    initial = round_trip(root, "initial", root / "original-message", create=True)
    assert [entry.name for entry in (old_dir / "authority").iterdir()] == [initial]
    seed_digest = None
    for stage in STAGES:
        if stage == "verified":
            # The independent client's real authenticated open must succeed before publication.
            marker = Path("/tmp/fail-managed-open")
            marker.touch()
            try:
                result = subprocess.run(command(root, "replace", algorithm, initial), capture_output=True)
                assert result.returncode != 0
                assert Path("/tmp/managed-open-refused").exists()
                assert round_trip(root, "initial", root / "original-message") == initial
            finally:
                marker.unlink()
                Path("/tmp/managed-open-refused").unlink(missing_ok=True)
        interrupted(root, algorithm, initial, stage)
        if stage != "intent":
            digest = hashlib.sha256((new_dir / "credential").read_bytes()).digest()
            if seed_digest is None:
                seed_digest = digest
            assert digest == seed_digest, "retry changed the private credential"
        if stage in ("published", "complete"):
            assert round_trip(root, "replace", root / "replacement-message", create=True) != initial
        else:
            assert round_trip(root, "initial", root / "original-message") == initial
        print("CUT_PASS", algorithm, stage, flush=True)

    replacement = selected(root)[0]
    invoke(command(root, "replace", algorithm, initial))
    assert selected(root)[0] == replacement
    wrong = subprocess.run(command(root, "replace", algorithm, "none"), capture_output=True)
    assert wrong.returncode != 0
    # A delayed retry of the initial operation must never switch the sender back.
    subprocess.run(command(root, "initial", algorithm, "none"), capture_output=True)
    assert round_trip(root, "replace", root / "replacement-message") == replacement
    assert sorted(p.name for p in (new_dir / "authority").iterdir()) == [replacement]
    invoke([SERVER, "disable", str(old_dir / "authority"), initial])
    check.request(old_dir / "socket", initial, "decapsulate",
                  (root / "original-message/ciphertext").read_bytes(), status=403)
    (root / "expected.json").write_text(json.dumps([initial, replacement]))
    print("PREPARED", algorithm, "exact=true retired_denied=true", flush=True)


def restore(root):
    old, new = json.loads((root / "expected.json").read_bytes())
    invoke([sys.executable, "/managed_provision.py", "--recover", str(root)])
    assert round_trip(root, "replace", root / "replacement-message") == new
    assert round_trip(root, "replace", root / "fresh-message", create=True) == new
    op = root / "operations" / "initial"
    # Explicitly test the persisted tombstone against a running retired provider,
    # even if recovery correctly chose to skip starting that version.
    with socket.socket(socket.AF_UNIX) as listener:
        path = root / "denial-probe.sock"
        listener.bind(str(path))
        path.chmod(0o666)
        listener.listen()
        process = check.start(listener, root.name, op / "credential", op / "authority")
        try:
            check.request(path, old, "decapsulate", (root / "original-message/ciphertext").read_bytes(), status=403)
        finally:
            process.terminate()
            process.wait(timeout=5)
            path.unlink()
    # An acknowledged operation with lost authority must fail closed on retry.
    # Preserve and restore the original directory inside this disposable fixture.
    authority = root / "operations/replace/authority"
    backup = authority.with_name("retained-authority")
    authority.rename(backup)
    try:
        result = subprocess.run(command(root, "replace", root.name, old), capture_output=True)
        assert result.returncode != 0
        assert not (authority / new / "active").exists()
        assert selected(root)[0] == new
    finally:
        if authority.exists():
            authority.rmdir()
        backup.rename(authority)
    assert round_trip(root, "replace", root / "replacement-message") == new
    published_op = root / "operations/replace"
    retained_op = root / "temporarily-offline-operation"
    published_op.rename(retained_op)
    try:
        result = subprocess.run([sys.executable, "/managed_provision.py", "--recover", str(root)],
                                capture_output=True)
        assert result.returncode != 0, "recovery reported success without the published operation"
        assert selected(root)[0] == new
    finally:
        retained_op.rename(published_op)
    invoke([sys.executable, "/managed_provision.py", "--recover", str(root)])
    assert round_trip(root, "replace", root / "replacement-message") == new
    print("AUTHORITY_LOSS_DENIED", root.name, flush=True)
    print("RESTORE_PASS", root.name, "retained_exact=true fresh_exact=true retired_http=403", flush=True)


def pending_across_boot(root, phase):
    """Carry a verified but unpublished operation through an entire guest restart."""
    algorithm = root.name
    state = root / "pending-test-state.json"
    credential = root / "operations/replace/credential"
    if phase == "prepare":
        root.mkdir(parents=True, mode=0o755)
        invoke(command(root, "initial", algorithm, "none"))
        old = round_trip(root, "initial", root / "old-message", create=True)
        interrupted(root, algorithm, old, "verified")
        assert round_trip(root, "initial", root / "old-message") == old
        state.write_text(json.dumps([old, hashlib.sha256(credential.read_bytes()).hexdigest()]))
        print("PENDING_ON_DISK", algorithm, flush=True)
        return
    old, fingerprint = json.loads(state.read_bytes())
    invoke([sys.executable, "/managed_provision.py", "--recover", str(root)])
    assert round_trip(root, "initial", root / "old-message") == old
    invoke(command(root, "replace", algorithm, old))
    assert hashlib.sha256(credential.read_bytes()).hexdigest() == fingerprint
    assert round_trip(root, "replace", root / "new-message", create=True) != old
    print("PENDING_RESUMED", algorithm, "same_credential=true exact=true", flush=True)


if __name__ == "__main__":
    phase = {"prepare": prepare, "restore": restore}[sys.argv[1]]
    Path(PROBE).write_text("""#!/bin/sh
if [ "$1" = open ] && [ -e /tmp/fail-managed-open ]; then
    touch /tmp/managed-open-refused
    exit 9
fi
exec /client "$@"
""")
    Path(PROBE).chmod(0o755)
    for algorithm in ALGORITHMS:
        phase(STORE / algorithm)
        pending_across_boot(STORE / "pending" / algorithm, sys.argv[1])
    os.sync()
