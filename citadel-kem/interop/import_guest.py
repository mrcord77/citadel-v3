"""Exercise customer-owned key import before and after a persistent guest reboot."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys

import check

STORE = Path(os.environ.get("CITADEL_IMPORT_STORE", "/store"))
SERVER = os.environ.get("CITADEL_IMPORT_PROVIDER", "/bin/service")
CLIENT = os.environ.get("CITADEL_IMPORT_CLIENT", "/client")
MANAGER = os.environ.get("CITADEL_IMPORT_MANAGER", "/managed_import.py")
PROVISION = os.environ.get("CITADEL_IMPORT_PROVISION", "/managed_provision.py")
check.SERVER = SERVER
IMPORT_METHOD = os.environ.get("CITADEL_IMPORT_METHOD", "hpke")
ALGORITHMS = ("xwing", "ml-kem-768", "ml-kem-1024")


def invoke(command, success=True):
    result = subprocess.run(list(map(str, command)), capture_output=True)
    assert (result.returncode == 0) == success, (command[:3], result.returncode, result.stderr[-1500:])
    return result


def selected(root):
    record = json.loads((root / "publication/current.json").read_bytes())
    public = base64.b64decode(record["public_key"], validate=True)
    assert record["version"] == record["algorithm"] + "-" + hashlib.sha256(public).hexdigest()
    return record["version"], public


def create(root, operation, algorithm, customer, predecessor, ttl=86400):
    result = invoke([sys.executable, MANAGER, "create", root, operation, algorithm, customer,
                   "--provider", SERVER, "--client", CLIENT,
                   "--runtime-uid", check.RUNTIME, "--application-uid", check.APPLICATION,
                   "--expected", predecessor, "--ttl", ttl, "--import-method", IMPORT_METHOD])
    if IMPORT_METHOD == "rsa-oaep-3072-sha256-aes256-kwp":
        descriptor=json.loads((root / "imports" / operation / "job.public").read_bytes())
        assert descriptor["suite"] == "RSA-OAEP-3072-SHA256-AES-256-KWP-Citadel-context-v1"
        assert descriptor["algorithm"] == algorithm
    return result


def wrap(job, seed, envelope, success=True):
    fingerprint = hashlib.sha256(job.read_bytes()).hexdigest()
    result=invoke([SERVER, "import-wrap", job, seed, envelope, fingerprint], success)
    if success and IMPORT_METHOD == "rsa-oaep-3072-sha256-aes256-kwp":
        descriptor=json.loads(job.read_bytes());packet=json.loads(envelope.read_bytes())
        assert len(base64.b64decode(packet["wrapped"],validate=True)) == 384+(32 if descriptor["algorithm"]=="xwing" else 64)+8
    return result


def inspect_job(root, name, phase, published, elapsed=False):
    job = root / "imports" / name
    def inventory():
        return {p.relative_to(job): hashlib.sha256(p.read_bytes()).digest()
                for p in job.rglob("*") if p.is_file()}
    before = inventory()
    result = json.loads(invoke([sys.executable, MANAGER, "status", root, name]).stdout)
    assert set(result) == {"operation_id", "algorithm", "customer_version", "receipt_state",
                           "currently_published", "expires", "deadline_elapsed"}
    assert result["operation_id"] == name and result["receipt_state"] == phase, result
    assert result["currently_published"] == published and result["deadline_elapsed"] == elapsed, result
    assert inventory() == before
    print("IMPORT_STATUS_PASS", result["algorithm"], phase, published, elapsed, flush=True)


def activate(root, operation, envelope, success=True):
    return invoke([sys.executable, MANAGER, "activate", root, operation, envelope], success)


def customer(root, algorithm, name):
    fixture = root / name
    fixture.mkdir(mode=0o700)
    raw = fixture / "raw-seed"
    with os.fdopen(os.open(raw, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
        file.write(os.urandom(32 if algorithm == "xwing" else 64))
    invoke([CLIENT, "customer-public", fixture, algorithm])
    public = (fixture / "public").read_bytes()
    version = algorithm + "-" + hashlib.sha256(public).hexdigest()
    # This ciphertext and authenticated message predate the import job.
    invoke([CLIENT, algorithm, fixture])
    return fixture, version


def open_message(root, operation, fixture):
    version, public = selected(root)
    assert public == (fixture / "public").read_bytes()
    secret = check.request(root / "operations" / operation / "socket", version, "decapsulate",
                           (fixture / "ciphertext").read_bytes())
    (fixture / "recipient-secret").write_bytes(secret)
    invoke([CLIENT, "open", fixture])
    return version


def original(root, algorithm):
    invoke([sys.executable, PROVISION, root, "original", algorithm, "--provider", SERVER,
            "--client", CLIENT, "--runtime-uid", check.RUNTIME, "--application-uid", check.APPLICATION,
            "--expected", "none"])
    old, public = selected(root)
    fixture = root / "old-message"
    fixture.mkdir(mode=0o700)
    (fixture / "public").write_bytes(public)
    invoke([CLIENT, algorithm, fixture])
    assert open_message(root, "original", fixture) == old
    return old, fixture


def rejection_keeps_old(root, original_version, old_fixture, operation, envelope):
    before = (root / "publication/current.json").read_bytes()
    activate(root, operation, envelope, False)
    assert (root / "publication/current.json").read_bytes() == before
    assert open_message(root, "original", old_fixture) == original_version


def cancel_interrupted(root, old, old_fixture):
    """Verify cancellation on both sides of the first durable enrollment."""
    algorithm = root.name
    for stage in ("credential", "enroll-committed"):
        name = "cancel-" + stage
        fixture, version = customer(root, algorithm, name + "-customer")
        create(root, name, algorithm, version, old)
        packet = fixture / "wrapped"
        wrap(root / "imports" / name / "job.public", fixture / "raw-seed", packet)
        driver = """
import os, sys
from pathlib import Path
import managed_import as m
import managed_provision as p
stage, root, operation, packet = sys.argv[1:]
def cut(label):
    if stage == 'credential' and label == 'credential':
        os._exit(77)
p.checkpoint = cut
original_run = p.subprocess.run
def interrupted_run(command, *args, **kwargs):
    result = original_run(command, *args, **kwargs)
    if stage == 'enroll-committed' and len(command) > 1 and command[1] == 'enroll':
        os._exit(77)
    return result
p.subprocess.run = interrupted_run
m.activate(Path(root), operation, Path(packet))
"""
        result = subprocess.run([sys.executable, "-c", driver, stage, str(root), name, str(packet)],
                                capture_output=True)
        assert result.returncode == 77, (stage, result.returncode, result.stderr[-1500:])
        operation = root / "operations" / name
        assert (operation / "credential").exists()
        if stage == "enroll-committed":
            assert (operation / "authority" / version / "active").is_file()
        invoke([sys.executable, MANAGER, "cancel", root, name])
        assert open_message(root, "original", old_fixture) == old
        assert not (root / "imports" / name / "imported/credential").exists()
        if stage == "credential":
            assert not (operation / "credential").exists()
            create(root, name + "-retry", algorithm, version, old)
            invoke([sys.executable, MANAGER, "cancel", root, name + "-retry"])
        else:
            assert not (operation / "authority" / version / "active").exists()
            listener_path = root / "cancel-denial"
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(listener_path))
                listener_path.chmod(0o666)
                listener.listen()
                process = check.start(listener, algorithm, operation / "credential", operation / "authority")
                try:
                    check.request(listener_path, version, "decapsulate",
                                  (fixture / "ciphertext").read_bytes(), status=403)
                finally:
                    process.terminate()
                    process.wait(timeout=5)
                    listener_path.unlink()
            result = subprocess.run([sys.executable, MANAGER, "create", str(root), name + "-retry", algorithm,
                                     version, "--provider", SERVER, "--client", CLIENT,
                                     "--runtime-uid", str(check.RUNTIME), "--application-uid", str(check.APPLICATION),
                                     "--expected", old], capture_output=True)
            assert result.returncode != 0
        print("IMPORT_CANCEL_INTERRUPTED", algorithm, stage, "old_exact=true", flush=True)


def prepare(root):
    root.mkdir(mode=0o755)
    algorithm = root.name
    old, old_fixture = original(root, algorithm)
    fixture, version = customer(root, algorithm, "customer")
    assert not (root / "imports").exists()
    created = create(root, "accepted", algorithm, version, old)
    response = json.loads(created.stdout)
    repeated = json.loads(create(root, "accepted", algorithm, version, old).stdout)
    assert response["job_public"] == repeated["job_public"]
    assert response["job_public_sha256"] == repeated["job_public_sha256"]
    job = root / "imports/accepted/job.public"
    envelope = fixture / "wrapped"
    wrap(job, fixture / "raw-seed", envelope)
    assert hashlib.sha256(job.read_bytes()).hexdigest() == response["job_public_sha256"]

    # Authentication tag modification must keep the existing selected key working.
    modified = fixture / "modified"
    payload = json.loads(envelope.read_bytes())
    suite, public_size, kem_ct_size = {
        "xwing": ("X-Wing", 1216, 1120),
        "ml-kem-768": ("ML-KEM-768", 1184, 1088),
        "ml-kem-1024": ("ML-KEM-1024", 1568, 1568),
    }[algorithm]
    descriptor = json.loads(job.read_bytes())
    if IMPORT_METHOD == "hpke":
        assert descriptor["suite"] == f"HPKE-{suite}-HKDF-SHA256-AES-256-GCM"
        assert len(base64.b64decode(descriptor["public_key"], validate=True)) == public_size
    elif IMPORT_METHOD == "rsa-oaep-3072-sha256":
        assert descriptor["suite"] == "RSA-OAEP-3072-SHA256-Citadel-context-v1"
    else:
        assert IMPORT_METHOD == "rsa-oaep-3072-sha256-aes256-kwp"
        assert descriptor["suite"] == "RSA-OAEP-3072-SHA256-AES-256-KWP-Citadel-context-v1"
    ciphertext = bytearray(base64.b64decode(payload["wrapped"], validate=True))
    seed_size=(fixture / "raw-seed").stat().st_size
    expected_size={"rsa-oaep-3072-sha256":384,"rsa-oaep-3072-sha256-aes256-kwp":384+seed_size+8}.get(IMPORT_METHOD,kem_ct_size+16+seed_size)
    assert len(ciphertext) == expected_size
    print("IMPORT_TRANSPORT", algorithm, descriptor["suite"], flush=True)
    inspect_job(root, "accepted", "created", False)
    ciphertext[-1] ^= 1
    payload["wrapped"] = base64.b64encode(ciphertext).decode("ascii")
    modified.write_text(json.dumps(payload))
    rejection_keeps_old(root, old, old_fixture, "accepted", modified)

    # Same algorithm with a different expected customer identity cannot accept this key.
    other, wrong = customer(root, algorithm, "other-customer")
    create(root, "wrong-identity", algorithm, wrong, old)
    wrong_envelope = fixture / "wrong-identity"
    wrap(root / "imports/wrong-identity/job.public", fixture / "raw-seed", wrong_envelope, False)
    assert not wrong_envelope.exists()

    # A packet for the accepted job cannot enter another recipient/job.
    wrong_root = STORE / ("other-" + algorithm)
    wrong_root.mkdir(mode=0o755)
    foreign = json.loads(create(wrong_root, "foreign", algorithm, version, "none").stdout)
    substituted = fixture / "substitution"
    invoke([SERVER, "import-wrap", foreign["job_public"], fixture / "raw-seed",
            substituted, response["job_public_sha256"]], False)
    assert not substituted.exists()
    activate(wrong_root, "foreign", envelope, False)
    assert not (wrong_root / "publication/current.json").exists()
    # A misplaced backup of the whole job includes a matching wrapping private key.
    # Its original recipient identity must still prevent activation here.
    misplaced = wrong_root / "imports/accepted"
    shutil.copytree(root / "imports/accepted", misplaced)
    activate(wrong_root, "accepted", envelope, False)
    assert not (wrong_root / "publication/current.json").exists()

    # Never return a new trusted fingerprint for a modified committed descriptor.
    approved_bytes = job.read_bytes()
    job.write_bytes(Path(foreign["job_public"]).read_bytes())
    try:
        invoke([sys.executable, MANAGER, "create", root, "accepted", algorithm, version,
                "--provider", SERVER, "--client", CLIENT, "--runtime-uid", check.RUNTIME,
                "--application-uid", check.APPLICATION, "--expected", old], False)
    finally:
        job.write_bytes(approved_bytes)
    assert json.loads(create(root, "accepted", algorithm, version, old).stdout)["job_public_sha256"] == response["job_public_sha256"]
    assert open_message(root, "original", old_fixture) == old

    if algorithm == "xwing":
        cancel_interrupted(root, old, old_fixture)

    # Repeat the same activation after each durable import boundary.
    for stage in ("packet", "unwrapped", "activated", "consumed"):
        driver = """
import os, sys
from pathlib import Path
import managed_import as m
stage, root, envelope = sys.argv[1:]
def stop(label):
    if label == stage:
        os._exit(77)
m.checkpoint = stop
m.activate(Path(root), 'accepted', Path(envelope))
"""
        result = subprocess.run([sys.executable, "-c", driver, stage, str(root), str(envelope)],
                                capture_output=True)
        assert result.returncode == 77, (stage, result.returncode, result.stderr[-1500:])
        if stage in ("packet", "unwrapped"):
            assert open_message(root, "original", old_fixture) == old
        else:
            assert open_message(root, "accepted", fixture) == version
        if stage == "packet":
            rejection_keeps_old(root, old, old_fixture, "accepted", modified)
        inspect_job(root, "accepted", "consumed" if stage == "consumed" else "packet-received",
                    stage in ("activated", "consumed"))
        print("IMPORT_CUT_PASS", algorithm, stage, flush=True)
    activate(root, "accepted", envelope)
    assert open_message(root, "accepted", fixture) == version
    assert not (root / "imports/accepted/job.private").exists()
    assert not (root / "imports/accepted/imported/credential").exists()
    assert not list((root / "imports/accepted").glob(".unwrapping-*"))
    credential = root / "operations/accepted/credential"
    digest = hashlib.sha256(credential.read_bytes()).hexdigest()
    activate(root, "accepted", envelope)
    assert hashlib.sha256(credential.read_bytes()).hexdigest() == digest
    assert open_message(root, "accepted", fixture) == version
    # Cancellation and expiry prevent accepting an otherwise authentic packet.
    cancel_fixture, cancel_version = customer(root, algorithm, "cancel-customer")
    create(root, "cancelled", algorithm, cancel_version, version)
    collision = subprocess.run([sys.executable, PROVISION, str(root), "cancelled", algorithm,
                                "--provider", SERVER, "--client", CLIENT,
                                "--runtime-uid", str(check.RUNTIME), "--application-uid", str(check.APPLICATION),
                                "--expected", version], capture_output=True)
    assert collision.returncode != 0
    assert open_message(root, "accepted", fixture) == version
    cancel_envelope = cancel_fixture / "wrapped"
    wrap(root / "imports/cancelled/job.public", cancel_fixture / "raw-seed", cancel_envelope)
    invoke([sys.executable, MANAGER, "cancel", root, "cancelled"])
    inspect_job(root, "cancelled", "cancelled", False)
    activate(root, "cancelled", cancel_envelope, False)
    assert not (root / "imports/cancelled/job.private").exists()
    assert open_message(root, "accepted", fixture) == version
    # Cancellation before enrollment permits a fresh request for the same customer key.
    create(root, "cancel-retry", algorithm, cancel_version, version)
    invoke([sys.executable, MANAGER, "cancel", root, "cancel-retry"])

    expired_fixture, expired_version = customer(root, algorithm, "expired-customer")
    create(root, "expired", algorithm, expired_version, version, ttl=1)
    expired_envelope = expired_fixture / "wrapped"
    wrap(root / "imports/expired/job.public", expired_fixture / "raw-seed", expired_envelope)
    import time
    time.sleep(1.1)
    inspect_job(root, "expired", "created", False, elapsed=True)
    activate(root, "expired", expired_envelope, False)
    assert open_message(root, "accepted", fixture) == version

    # Existing valid imported key cannot be accepted under a second operation.
    result = subprocess.run([sys.executable, MANAGER, "create", str(root), "duplicate", algorithm, version,
                             "--provider", SERVER, "--client", CLIENT, "--runtime-uid", str(check.RUNTIME),
                             "--application-uid", str(check.APPLICATION), "--expected", version], capture_output=True)
    assert result.returncode != 0
    invoke([SERVER, "disable", root / "operations/original/authority", old])
    check.request(root / "operations/original/socket", old, "decapsulate",
                  (old_fixture / "ciphertext").read_bytes(), status=403)
    # The key registry also refuses a customer's copy of an ordinary retired key.
    result = subprocess.run([sys.executable, MANAGER, "create", str(root), "old-import", algorithm, old,
                             "--provider", SERVER, "--client", CLIENT, "--runtime-uid", str(check.RUNTIME),
                             "--application-uid", str(check.APPLICATION), "--expected", version], capture_output=True)
    assert result.returncode != 0
    (root / "expected.json").write_text(json.dumps([old, version, digest]))
    first = json.loads(invoke([sys.executable, MANAGER, "list", root, "--page-size", "1"]).stdout)
    assert len(first["operation_ids"]) == 1 and first["next_page_token"]
    invoke([sys.executable, MANAGER, "list", wrong_root, "--page-token", first["next_page_token"]], False)
    invoke([sys.executable, MANAGER, "list", root, "--page-size", "101"], False)
    invoke([sys.executable, MANAGER, "list", root, "--page-token", "!"], False)
    (root / "import-page.json").write_text(json.dumps(first))
    print("IMPORT_LIST_PREPARED", algorithm, "foreign_recipient_denied=true", flush=True)
    print("IMPORT_PREPARED", algorithm, "preimport_exact=true tamper_denied=true wrong_job_denied=true retry_same=true", flush=True)


def restore(root):
    old, version, digest = json.loads((root / "expected.json").read_bytes())
    invoke([sys.executable, PROVISION, "--recover", root])
    assert open_message(root, "accepted", root / "customer") == version
    assert hashlib.sha256((root / "operations/accepted/credential").read_bytes()).hexdigest() == digest
    page = json.loads((root / "import-page.json").read_bytes())
    names = list(page["operation_ids"])
    while page["next_page_token"] is not None:
        page = json.loads(invoke([sys.executable, MANAGER, "list", root, "--page-size", "2",
                                  "--page-token", page["next_page_token"]]).stdout)
        ids = page["operation_ids"]
        assert 1 <= len(ids) <= 2 and ids == sorted(ids) and names[-1] < ids[0]
        names.extend(ids)
    expected = sorted(p.name for p in (root / "imports").iterdir() if p.is_dir() and not p.name.startswith("."))
    assert names == expected
    assert {"accepted", "cancelled", "expired"} <= set(names)
    print("IMPORT_LIST_RESTORED", root.name, "all_jobs_once=true", flush=True)
    inspect_job(root, "accepted", "consumed", True)
    activate(root, "accepted", root / "customer/wrapped")
    assert open_message(root, "accepted", root / "customer") == version
    # A retained valid ciphertext still gets explicit denial from retired old authority.
    operation = root / "operations/original"
    with socket.socket(socket.AF_UNIX) as listener:
        endpoint = root / "old-probe"
        listener.bind(str(endpoint))
        endpoint.chmod(0o666)
        listener.listen()
        process = check.start(listener, root.name, operation / "credential", operation / "authority")
        try:
            check.request(endpoint, old, "decapsulate", (root / "old-message/ciphertext").read_bytes(), status=403)
        finally:
            process.terminate()
            process.wait(timeout=5)
            endpoint.unlink()
    # Retiring an imported key cannot be undone by retrying or reimporting it.
    invoke([SERVER, "disable", root / "operations/accepted/authority", version])
    activate(root, "accepted", root / "customer/wrapped", False)
    result = subprocess.run([sys.executable, MANAGER, "create", str(root), "resurrect", root.name, version,
                             "--provider", SERVER, "--client", CLIENT, "--runtime-uid", str(check.RUNTIME),
                             "--application-uid", str(check.APPLICATION), "--expected", version], capture_output=True)
    assert result.returncode != 0
    check.request(root / "operations/accepted/socket", version, "decapsulate",
                  (root / "customer/ciphertext").read_bytes(), status=403)
    print("IMPORT_RESTORED", root.name, "preimport_exact=true retry_same=true retired_denied=true reimport_denied=true", flush=True)


def pending(root, phase):
    algorithm = root.name
    if phase == "prepare":
        root.mkdir(mode=0o755, parents=True)
        old, old_fixture = original(root, algorithm)
        fixture, version = customer(root, algorithm, "customer")
        create(root, "accepted", algorithm, version, old)
        envelope = fixture / "wrapped"
        wrap(root / "imports/accepted/job.public", fixture / "raw-seed", envelope)
        driver = """
import os,sys
from pathlib import Path
import managed_import as m
def stop(label):
    if label == 'packet':
        os._exit(77)
m.checkpoint=stop
m.activate(Path(sys.argv[1]), 'accepted', Path(sys.argv[2]))
"""
        result = subprocess.run([sys.executable, "-c", driver, str(root), str(envelope)], capture_output=True)
        assert result.returncode == 77, result.stderr[-1500:]
        assert open_message(root, "original", old_fixture) == old
        credential = root / "imports/accepted/imported/credential"
        digest = hashlib.sha256(credential.read_bytes()).hexdigest()
        (root / "expected.json").write_text(json.dumps([old, version, digest]))
        print("IMPORT_PENDING", algorithm, flush=True)
        return
    old, version, digest = json.loads((root / "expected.json").read_bytes())
    invoke([sys.executable, PROVISION, "--recover", root])
    assert open_message(root, "original", root / "old-message") == old
    fixture = root / "customer"
    envelope = fixture / "wrapped"
    payload = json.loads(envelope.read_bytes())
    ciphertext = bytearray(base64.b64decode(payload["wrapped"], validate=True))
    ciphertext[-1] ^= 1
    payload["wrapped"] = base64.b64encode(ciphertext).decode("ascii")
    modified = fixture / "post-reboot-modified"
    modified.write_text(json.dumps(payload))
    rejection_keeps_old(root, old, root / "old-message", "accepted", modified)
    activate(root, "accepted", envelope)
    assert hashlib.sha256((root / "operations/accepted/credential").read_bytes()).hexdigest() == digest
    assert open_message(root, "accepted", fixture) == version
    print("IMPORT_PENDING_RESUMED", algorithm, "same_credential=true exact=true", flush=True)


if __name__ == "__main__":
    for algorithm in ALGORITHMS:
        {"prepare": prepare, "restore": restore}[sys.argv[1]](STORE / algorithm)
        pending(STORE / "pending" / algorithm, sys.argv[1])
    os.sync()
