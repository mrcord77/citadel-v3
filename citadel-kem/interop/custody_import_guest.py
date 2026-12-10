"""Qualify imported customer keys against retained witnesses across two kernels."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

import check
import import_guest as original

STORE = Path(os.environ.get("CITADEL_IMPORT_STORE", "/store"))
WITNESSES = Path(os.environ.get("CITADEL_IMPORT_WITNESSES", "/witness"))
SERVER = original.SERVER
CLIENT = original.CLIENT
MANAGER = original.MANAGER
PROVISION = original.PROVISION
SIGNER = os.environ.get("CITADEL_IMPORT_SIGNER", "/custodian")


def invoke(command, success=True):
    print("CUSTODY_STEP", Path(str(command[0])).name, str(command[1]), flush=True)
    result = subprocess.run(list(map(str, command)), capture_output=True, timeout=120)
    assert (result.returncode == 0) == success, (command[:4], result.returncode, result.stderr[-2500:])
    return result


def signed_lease(witness, version, fixture, indices=(0, 1)):
    keys = []
    signatures = []
    start = int(time.time()) - 5
    end = start + 600
    target = hashlib.sha256((fixture / "ciphertext").read_bytes()).hexdigest()
    for i in range(2):
        directory = STORE / ("signer-" + str(i))
        command = check.as_uid(49060 + i, SIGNER)
        if not directory.exists():
            directory.mkdir(mode=0o700)
            os.chown(directory, 49060 + i, 49060 + i)
            key = invoke([*command, "keygen", directory / "seed"]).stdout.decode().strip()
            (STORE / ("signer-public-" + str(i))).write_text(key)
        keys.append((STORE / ("signer-public-" + str(i))).read_text())
    for i in indices:
        command = check.as_uid(49060 + i, SIGNER)
        signatures.append(invoke([*command, "sign-release", STORE / ("signer-" + str(i)) / "seed",
                                  (witness / "witness-id").read_text(), version, target,
                                  start, end]).stdout.decode().strip())
    slot = witness / version
    (slot / "release-keys.json").write_text(json.dumps(dict(public_keys=keys)))
    leases = slot / "leases"
    leases.mkdir(mode=0o755, exist_ok=True)
    (leases / (target + ".json")).write_text(json.dumps(dict(start=start, end=end, signatures=signatures)))
    os.sync()


def exact(root, fixture, version):
    socket = root / "operations/accepted/socket"
    ciphertext = (fixture / "ciphertext").read_bytes()
    # Production socket permissions deny this UID before HTTP reaches the provider.
    denied = subprocess.run(check.as_uid(check.OTHER, "curl", "-sS", "--max-time", "5",
                            "--unix-socket", str(socket), "http://localhost/"), capture_output=True)
    assert denied.returncode != 0
    # Deliberately widen the test socket to exercise the independent peer check too.
    socket.chmod(0o666)
    try:
        check.request(socket, version, "decapsulate", ciphertext, uid=check.OTHER, status=403)
    finally:
        socket.chmod(0o600)
    secret = check.request(socket, version, "decapsulate", ciphertext)
    assert secret == (fixture / "sender-secret").read_bytes(), "shared secret differs from independent client"
    (fixture / "recipient-secret").write_bytes(secret)
    invoke([CLIENT, "open", fixture])


def exercise(custody, algorithm, phase):
    label = custody + "-" + algorithm
    root = STORE / label
    witness = WITNESSES / label
    fixture = STORE / ("customer-" + label)
    if phase == "prepare":
        root.mkdir(mode=0o755)
        witness.mkdir(mode=0o755)
        invoke([SERVER, "init-witness", witness])
        fixture, version = original.customer(STORE, algorithm, "customer-" + label)
        for file in fixture.iterdir():
            file.chmod(0o600)
        command = [sys.executable, MANAGER, "create", root, "accepted", algorithm, version,
                   "--provider", SERVER, "--client", CLIENT, "--runtime-uid", check.RUNTIME,
                   "--application-uid", check.APPLICATION, "--expected", "none",
                   "--custody", custody, "--witness", witness]
        if custody == "release":
            command += ["--verification", fixture]
        invoke(command)
        job = root / "imports/accepted/job.public"
        envelope = fixture / "wrapped"
        original.wrap(job, fixture / "raw-seed", envelope)
        # A damaged ciphertext must leave the import available for correction.
        damaged = fixture / "damaged"
        data = json.loads(envelope.read_bytes())
        ciphertext = bytearray(base64.b64decode(data["wrapped"], validate=True))
        ciphertext[-1] ^= 1
        data["wrapped"] = base64.b64encode(ciphertext).decode("ascii")
        damaged.write_text(json.dumps(data))
        refusal = original.activate(root, "accepted", damaged, False)
        assert b"wrapped seed authentication failed" in refusal.stderr, refusal.stderr[-2500:]
        assert not (root / "publication/current.json").exists()
        # Restore after the first durable credential/enrollment boundary.
        driver = """
import os, sys
from pathlib import Path
import managed_import as imports
import managed_provision as managed
def cut(stage):
    if stage == 'enrolled':
        os._exit(77)
managed.checkpoint = cut
imports.activate(Path(sys.argv[1]), 'accepted', Path(sys.argv[2]))
"""
        result = subprocess.run([sys.executable, "-c", driver, str(root), str(envelope)], capture_output=True)
        assert result.returncode == 77, result.stderr[-2500:]
        if custody == "release":
            refusal = original.activate(root, "accepted", envelope, False)
            assert b"HTTP 403" in refusal.stderr, refusal.stderr[-2500:]
            assert not (root / "publication/current.json").exists()
            for signer in (0, 1):
                signed_lease(witness, version, fixture, (signer, signer))
                refusal = original.activate(root, "accepted", envelope, False)
                assert b"HTTP 403" in refusal.stderr, refusal.stderr[-2500:]
                assert not (root / "publication/current.json").exists()
            signed_lease(witness, version, fixture)
        original.activate(root, "accepted", envelope)
        exact(root, fixture, version)
        original.activate(root, "accepted", envelope)
        shutil.copytree(root / "operations/accepted/authority", root / "saved-authority")
        digest = hashlib.sha256((root / "operations/accepted/credential").read_bytes()).hexdigest()
        (root / "expected.json").write_text(json.dumps(dict(version=version, credential_sha256=digest)))
        print(f"CUSTODY_IMPORT_PASS phase={phase} custody={custody} algorithm={algorithm} "
              "exact=true tamper_denied=true interrupted_resumed=true retry_same=true "
              f"two_signatures_required={custody == 'release'}", flush=True)
        return
    expected = json.loads((root / "expected.json").read_bytes())
    version = expected["version"]
    if custody == "release":
        signed_lease(witness, version, fixture)
    invoke([sys.executable, PROVISION, "--recover", root])
    exact(root, fixture, version)
    original.activate(root, "accepted", fixture / "wrapped")
    credential = root / "operations/accepted/credential"
    assert hashlib.sha256(credential.read_bytes()).hexdigest() == expected["credential_sha256"]
    authority = root / "operations/accepted/authority"
    invoke([SERVER, "disable-guarded", authority, version, witness])
    print("CUSTODY_REVOKED", custody, algorithm, flush=True)
    check.request(root / "operations/accepted/socket", version, "decapsulate",
                  (fixture / "ciphertext").read_bytes(), status=403)
    # Roll back only the local authority, retaining the independently durable witness.
    authority.rename(root / "disabled-authority")
    shutil.copytree(root / "saved-authority", authority)
    print("CUSTODY_STALE_RESTORE", custody, algorithm, flush=True)
    original.activate(root, "accepted", fixture / "wrapped", False)
    check.request(root / "operations/accepted/socket", version, "decapsulate",
                  (fixture / "ciphertext").read_bytes(), status=403)
    print(f"CUSTODY_IMPORT_PASS phase={phase} custody={custody} algorithm={algorithm} "
          "exact=true same_credential=true revoked_denied=true stale_local_restore_denied=true", flush=True)


if __name__ == "__main__":
    assert os.geteuid() == 0
    assert STORE.stat().st_dev != WITNESSES.stat().st_dev
    for custody in ("guarded", "release"):
        for algorithm in ("xwing", "ml-kem-768", "ml-kem-1024"):
            exercise(custody, algorithm, sys.argv[1])
    os.sync()
