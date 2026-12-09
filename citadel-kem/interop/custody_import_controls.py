"""Run operator import regression controls with real provider and sender binaries."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import managed_import as imports
import managed_provision as managed


def passed(case):
    print(json.dumps(dict(case=case, passed=True)), flush=True)


def refused(case, action, reason=None):
    try:
        action()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        if reason is not None:
            assert reason in str(error), (case, str(error))
        passed(case)
    else:
        raise AssertionError(f"{case} unexpectedly succeeded")


def invoke(*command):
    return subprocess.run(list(map(str, command)), check=True, capture_output=True)


def witness(directory, provider):
    directory.mkdir(mode=0o755)
    invoke(provider, "init-witness", directory)
    return directory


def customer(directory, client):
    directory.mkdir(mode=0o700)
    raw = directory / "raw-seed"
    raw.write_bytes(os.urandom(32))
    raw.chmod(0o600)
    invoke(client, "customer-public", directory, "xwing")
    invoke(client, "xwing", directory)
    for entry in directory.iterdir():
        entry.chmod(0o600)
    version = "xwing-" + hashlib.sha256((directory / "public").read_bytes()).hexdigest()
    return directory, version


def policy_controls(base, provider, client):
    root = base / "policy"
    root.mkdir()
    guard = witness(base / "policy-witness", provider)
    policy = managed.custody_policy(root, "release", guard)
    assert not (root / "custody.json").exists()
    passed("custody-preflight-does-not-commit-policy")
    managed.commit_custody_policy(root, policy)
    assert managed.custody_policy(root, "release", guard) == policy
    passed("same-custody-policy-is-idempotent")
    refused("single-provider-downgrade", lambda: managed.custody_policy(root),
            "differs from its retained policy")
    refused("guarded-provider-downgrade",
            lambda: managed.custody_policy(root, "guarded", guard),
            "differs from its retained policy")
    identity = (guard / "witness-id").read_bytes()
    (guard / "witness-id").unlink()
    refused("missing-witness", lambda: managed.custody_policy(root, "release", guard))
    (guard / "witness-id").write_bytes(b"b" * 64)
    refused("replacement-witness", lambda: managed.custody_policy(root, "release", guard),
            "differs from its retained policy")
    (guard / "witness-id").write_bytes(identity)
    jobs = root / "imports"
    jobs.mkdir()
    pending = jobs / "pending"
    pending.mkdir()
    managed.write_json(pending / "intent.json", policy)
    (root / "custody.json").unlink()
    refused("missing-policy-before-enrollment-refuses-single",
            lambda: managed.custody_policy(root), "missing its recipient policy")
    refused("missing-policy-before-enrollment-refuses-elevated",
            lambda: managed.custody_policy(root, "release", guard),
            "missing its recipient policy")
    managed.write_json(pending / "intent.json", dict(algorithm="xwing"))
    refused("pending-historic-single-import-refuses-custody-switch",
            lambda: managed.custody_policy(root, "release", guard), "custody migration")
    assert managed.custody_policy(root) == dict(custody="single")
    passed("pending-historic-single-import-is-preserved")
    fresh = base / "invalid-create"
    refused("failed-create-refuses-unapproved-predecessor",
            lambda: imports.create(fresh, "bad", "xwing", "xwing-" + "a" * 64,
                                   provider, client, 49051, 49052, "xwing-" + "b" * 64,
                                   custody="guarded", witness=guard),
            "publication changed")
    assert not (fresh / "custody.json").exists()
    passed("failed-create-does-not-pin-recipient")


def staging_controls(base):
    parent = base / "staging"
    parent.mkdir()
    allowed = {"intent.json": None, "context": None, "job.private": None,
               "job.public": None,
               "verification": {"public", "ciphertext", "sender-secret", "record"}}
    for case in ("valid", "unknown", "nested-symlink", "hardlink", "wrong-owner"):
        stage = parent / (".preparing-" + case)
        stage.mkdir(mode=0o700)
        private = stage / "job.private"
        private.write_bytes(b"synthetic-private")
        private.chmod(0o600)
        folder = stage / "verification"
        folder.mkdir(mode=0o700)
        data = folder / "public"
        data.write_bytes(b"synthetic-public")
        data.chmod(0o400)
        if case == "unknown":
            (folder / "unknown").write_bytes(b"retain")
        elif case == "nested-symlink":
            data.unlink()
            folder.rmdir()
            folder.symlink_to(base, target_is_directory=True)
        elif case == "hardlink":
            os.link(data, parent / "retained-link")
        elif case == "wrong-owner":
            os.chown(data, 49051, 49051)
        imports.cleanup_staging(parent, ".preparing-", allowed)
        if case == "valid":
            assert not stage.exists()
        else:
            assert stage.exists() and private.read_bytes() == b"synthetic-private"
        passed("staging-" + case)


def context_controls(base, provider, client):
    fixture, version = customer(base / "context-customer", client)
    guard = witness(base / "context-witness", provider)
    root = base / "context-recipient"
    state = imports.create(root, "context", "xwing", version, provider, client,
                           49051, 49052, "none", custody="release", witness=guard,
                           verification=fixture)
    job = root / "imports/context"
    descriptor = json.loads((job / "job.public").read_bytes())
    context = json.loads(base64.b64decode(descriptor["context"], validate=True))
    assert context["verification_sha256"] == state["verification_sha256"]
    imports.validate_job(root, job)
    passed("authenticated-job-context-includes-verification-digest")
    original = imports.read_state(job)
    altered = dict(original, verification_sha256="0" * 64)
    managed.write_json(job / "intent.json", altered)
    refused("intent-only-verification-digest-substitution",
            lambda: imports.validate_job(root, job), "committed intent")
    managed.write_json(job / "intent.json", original)
    ciphertext = job / "verification/ciphertext"
    ciphertext.write_bytes(b"changed-ciphertext")
    refused("retained-verification-ciphertext-substitution",
            lambda: imports.validate_job(root, job), "verification fixture")
    (fixture / "sender-secret").chmod(0o644)
    refused("public-verification-secret-file",
            lambda: managed.verification_files(fixture), "private regular file")


def cancellation_controls(base, witness_base, provider, client):
    fixture, version = customer(base / "cancel-customer", client)
    guard = witness(witness_base / "cancel-witness", provider)
    root = base / "cancel-recipient"
    description = imports.create(root, "cancel", "xwing", version, provider, client,
                                 49051, 49052, "none", custody="guarded", witness=guard)
    packet = fixture / "wrapped"
    invoke(provider, "import-wrap", root / "imports/cancel/job.public",
           fixture / "raw-seed", packet, description["job_public_sha256"])
    original_checkpoint = managed.checkpoint

    class StopBeforeEnrollment(Exception):
        pass

    def stop(stage):
        if stage == "credential":
            raise StopBeforeEnrollment()

    managed.checkpoint = stop
    try:
        try:
            imports.activate(root, "cancel", packet)
        except StopBeforeEnrollment:
            pass
        else:
            raise AssertionError("credential checkpoint did not interrupt activation")
    finally:
        managed.checkpoint = original_checkpoint
    operation = root / "operations/cancel"
    credential = operation / "credential"
    retained = base / "retained-credential"
    retained.write_bytes(credential.read_bytes())
    retained.chmod(0o400)
    authority = operation / "authority"
    authority.mkdir(mode=0o755)
    invoke(provider, "enroll-guarded", "xwing", credential, authority, guard)
    local_slot = authority / version
    assert local_slot.resolve().is_relative_to(base.resolve())
    shutil.rmtree(local_slot)
    assert (guard / version / "active").exists()
    assert "version" not in managed.configuration(operation)
    passed("witness-only-partial-enrollment-fixture")
    result = imports.cancel(root, "cancel")
    assert result["cancelled"]
    assert not (guard / version / "active").exists()
    assert not credential.exists()
    assert not local_slot.exists()
    config = managed.configuration(operation)
    assert config["cancelled_witness_only"] and not config.get("cancelled_unenrolled")
    passed("witness-only-cancellation-denies-and-retains-tombstone")
    assert imports.cancel(root, "cancel")["cancelled"]
    passed("witness-only-cancellation-retry")
    refused("witness-tombstone-refuses-reenrollment",
            lambda: invoke(provider, "enroll-guarded", "xwing", retained, authority, guard))
    refused("cancelled-witness-version-refuses-new-import",
            lambda: imports.create(root, "new", "xwing", version, provider, client,
                                   49051, 49052, "none", custody="guarded", witness=guard),
            "already belongs")
    refused("cancelled-import-refuses-activation",
            lambda: imports.activate(root, "cancel", packet), "cancelled")
    assert not (root / "publication/current.json").exists()
    passed("cancelled-import-was-never-published")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("provider", type=Path)
    parser.add_argument("client", type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run as root on a disposable Linux host")
    provider, client = map(lambda path: str(path.resolve()), (args.provider, args.client))
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="citadel-import-controls-") as temporary:
        base = Path(temporary)
        with tempfile.TemporaryDirectory(prefix="citadel-import-witness-", dir="/dev/shm") as other:
            witness_base = Path(other)
            assert base.stat().st_dev != witness_base.stat().st_dev
            policy_controls(base, provider, client)
            staging_controls(base)
            context_controls(base, provider, client)
            cancellation_controls(base, witness_base, provider, client)


if __name__ == "__main__":
    main()
