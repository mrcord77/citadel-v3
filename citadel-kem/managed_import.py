"""Create a recipient-bound quantum-safe import job and activate its wrapped key."""
import argparse
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import heapq
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time

import managed_provision as managed
import sender_publication


def checkpoint(stage):
    """Durable boundaries used by the disposable acceptance driver."""
    return None


def valid_id(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", value):
        raise ValueError("invalid operation ID")


def read_state(job):
    with managed.private_file(job / "intent.json") as source:
        return json.load(source)


def staging_removals(directory, allowed):
    """Validate the complete known staging tree before scheduling any removal."""
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        return None
    removals = []
    for entry in directory.iterdir():
        if entry.name not in allowed:
            return None
        children = allowed.get(entry.name) if isinstance(allowed, dict) else None
        if children is not None:
            nested = staging_removals(entry, children)
            if nested is None:
                return None
            removals.extend(nested)
        else:
            info = entry.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022 or info.st_nlink != 1):
                return None
            removals.append((entry, False))
    removals.append((directory, True))
    return removals


def cleanup_staging(parent, prefix, allowed):
    """Remove only fully validated, known, operator-private staging trees."""
    changed = False
    for directory in parent.iterdir():
        if not directory.name.startswith(prefix):
            continue
        removals = staging_removals(directory, allowed)
        if removals is None:
            continue
        for entry, is_directory in removals:
            if is_directory:
                entry.rmdir()
            else:
                entry.unlink()
        changed = True
    if changed:
        managed.sync_directory(parent)


@contextmanager
def recipient_lock(root):
    if os.geteuid() != 0:
        raise ValueError("import administration requires the trusted root operator")
    root = Path(os.path.abspath(root))
    managed.managed_directory(root)
    imports = root / "imports"
    managed.managed_directory(imports)
    with managed.namespace_lock(root):
        with managed.private_file(imports / "imports.lock", "ab") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            cleanup_staging(imports, ".preparing-",
                            {"intent.json": None, "context": None, "job.private": None,
                             "job.public": None,
                             "verification": {"public", "ciphertext", "sender-secret", "record"}})
            yield root, imports


def current(root):
    publication = root / "publication"
    if not publication.exists():
        return "none"
    managed.managed_directory(publication, create=False)
    return managed.current_publication(publication)


def reject_duplicate(root, operation_id, version):
    operations = root / "operations"
    if operations.exists():
        managed.managed_directory(operations, create=False)
        for operation in operations.iterdir():
            managed.managed_directory(operation, create=False)
            if operation.name == operation_id:
                continue
            if (operation / "operation.json").exists():
                config = managed.configuration(operation)
                if (config.get("version") == version
                        or (config.get("imported_version") == version
                            and not config.get("cancelled_unenrolled"))):
                    raise ValueError("key already belongs to another retained operation")
            authority = operation / "authority"
            if os.path.lexists(authority):
                managed.managed_directory(authority, create=False)
                if os.path.lexists(authority / version):
                    raise ValueError("key has a retained enrollment in another operation")
    for job in (root / "imports").iterdir():
        if job.name == operation_id or job.name.startswith(".") or not job.is_dir():
            continue
        managed.managed_directory(job, create=False)
        previous = read_state(job)
        if previous["customer_version"] == version and not previous.get("cancelled"):
            raise ValueError("key is already reserved by another import operation")


def description(job, state):
    descriptor = os.open(job / "job.public", os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022 or info.st_nlink != 1):
            raise ValueError("public job descriptor must be operator-controlled")
        data = source.read(16385)
        if len(data) > 16384:
            raise ValueError("public job descriptor is too large")
    digest = hashlib.sha256(data).hexdigest()
    if digest != state["job_public_sha256"]:
        raise ValueError("public job descriptor differs from its committed fingerprint")
    return dict(job_public=str(job / "job.public"), **state)


def validate_job(root, job):
    state = read_state(job)
    if state["operation_id"] != job.name:
        raise ValueError("import job belongs to a different operation")
    with managed.private_file(root / "imports" / "recipient.json") as source:
        if json.load(source)["recipient"] != state["recipient"]:
            raise ValueError("import job belongs to a different recipient")
    expected_context = dict(protocol="citadel-customer-import-v1", recipient=state["recipient"],
                            operation_id=state["operation_id"], algorithm=state["algorithm"],
                            customer_version=state["customer_version"], expected=state["expected"],
                            expires=state["expires"])
    policy = managed.custody_policy(root, state.get("custody", "single"), state.get("witness"))
    if state.get("witness_id") != policy.get("witness_id"):
        raise ValueError("import witness differs from retained custody")
    if state.get("custody", "single") != "single":
        expected_context.update(policy)
    if state.get("custody") == "release":
        expected_context["verification_sha256"] = state["verification_sha256"]
    with managed.private_file(job / "context") as source:
        if json.load(source) != expected_context:
            raise ValueError("import job custody differs from committed intent")
    if state.get("custody") == "release":
        if managed.verification_digest(managed.verification_files(job / "verification")) != state["verification_sha256"]:
            raise ValueError("verification fixture differs from committed receipt")
    description(job, state)
    return state


def validate_import_operation(operation, state):
    if not operation.exists():
        return
    managed.managed_directory(operation, create=False)
    if not (operation / "operation.json").exists():
        if any(entry.name != "operation.lock" for entry in operation.iterdir()):
            raise ValueError("import operation state is missing")
        return
    config = managed.configuration(operation)
    for field in ("algorithm", "provider", "client", "runtime_uid", "application_uid", "expected"):
        if config.get(field) != state[field]:
            raise ValueError("existing operation belongs to different provisioning arguments")
    for field in ("custody", "witness", "witness_id", "verification_sha256"):
        if config.get(field, "single" if field == "custody" else None) != state.get(
                field, "single" if field == "custody" else None):
            raise ValueError("existing operation belongs to different custody")
    if config.get("imported_version") != state["customer_version"]:
        raise ValueError("existing operation does not belong to this import")



def create(root, operation_id, algorithm, customer_version, provider, client,
           runtime_uid, application_uid, expected, ttl=86400, custody="single", witness=None,
           verification=None, import_method="hpke"):
    valid_id(operation_id)
    if import_method not in ("hpke", "rsa-oaep-3072-sha256", "rsa-oaep-3072-sha256-aes256-kwp"):
        raise ValueError("unsupported import method")
    if import_method != "hpke" and (custody != "single" or algorithm == "hqc-1-v5.1"):
        raise ValueError("RSA import supports only the three standard software seed targets")
    if algorithm not in sender_publication.SIZES:
        raise ValueError("unsupported algorithm")
    if not re.fullmatch(re.escape(algorithm) + r"-[0-9a-f]{64}", customer_version):
        raise ValueError("invalid customer version")
    if ttl < 1 or ttl > 604800:
        raise ValueError("import job lifetime must be 1 to 604800 seconds")
    if runtime_uid <= 0 or application_uid <= 0 or runtime_uid == application_uid:
        raise ValueError("use distinct non-root runtime and application UIDs")
    proposed = dict(algorithm=algorithm, customer_version=customer_version,
                    provider=str(Path(provider).resolve()), client=str(Path(client).resolve()),
                    runtime_uid=runtime_uid, application_uid=application_uid, expected=expected,
                    ttl=ttl, operation_id=operation_id)
    if import_method != "hpke":
        proposed["import_method"] = import_method
    with recipient_lock(root) as (root, imports):
        policy = managed.custody_policy(root, custody, witness)
        if custody != "single":
            proposed.update(policy)
        fixture = None
        if custody == "release":
            if verification is None:
                raise ValueError("release import requires an independent verification fixture")
            fixture = managed.verification_files(verification)
            if sender_publication.identity(algorithm, fixture["public"]) != customer_version:
                raise ValueError("verification fixture differs from approved customer key")
            proposed["verification_sha256"] = managed.verification_digest(fixture)
        elif verification is not None:
            raise ValueError("fixed verification fixture requires release custody")
        job = imports / operation_id
        if os.path.lexists(job):
            managed.managed_directory(job, create=False)
            state = validate_job(root, job)
            if state.get("import_method", "hpke") != import_method:
                raise ValueError("import operation ID already belongs to another wrapping method")
            if any(state.get(k) != v for k, v in proposed.items()):
                raise ValueError("import operation ID already belongs to different arguments")
            if state.get("cancelled"):
                raise ValueError("import operation was cancelled")
            if not state.get("consumed") and time.time() >= state["expires"]:
                raise ValueError("import operation expired")
            return description(job, state)
        if (root / "operations" / operation_id).exists():
            raise ValueError("operation ID already belongs to managed provisioning")
        if current(root) != expected:
            raise ValueError("publication changed since import was approved")
        reject_duplicate(root, operation_id, customer_version)
        recipient_file = imports / "recipient.json"
        if not recipient_file.exists():
            if any(entry.is_dir() and not entry.name.startswith(".") for entry in imports.iterdir()):
                raise ValueError("recipient identity is missing; restore retained import state")
            managed.write_json(recipient_file, dict(recipient=secrets.token_hex(32)))
        with managed.private_file(recipient_file) as source:
            recipient = json.load(source)["recipient"]
        state = dict(proposed, recipient=recipient, expires=int(time.time()) + ttl)
        # The public job is disclosed only after the whole directory is committed.
        # A crash leaves a root-private orphan that never acquired this operation ID.
        with tempfile.TemporaryDirectory(dir=imports, prefix=".preparing-") as temp:
            staged = Path(temp)
            context = dict(protocol="citadel-customer-import-v1", recipient=recipient,
                           operation_id=operation_id, algorithm=algorithm,
                           customer_version=customer_version, expected=expected,
                           expires=state["expires"])
            if custody != "single":
                context.update(policy)
            if fixture is not None:
                context["verification_sha256"] = state["verification_sha256"]
                directory = staged / "verification"
                directory.mkdir(mode=0o700)
                for name, data in fixture.items():
                    with (directory / name).open("xb") as saved:
                        os.chmod(saved.name, 0o400)
                        saved.write(data)
                        saved.flush()
                        os.fsync(saved.fileno())
                managed.sync_directory(directory)
            managed.write_json(staged / "intent.json", state)
            managed.write_json(staged / "context", context)
            subprocess.run(managed.custody_command(
                dict(provider=provider, **policy), {"hpke":"import-job-create", "rsa-oaep-3072-sha256":"import-job-create-rsa", "rsa-oaep-3072-sha256-aes256-kwp":"import-job-create-rsa-kwp"}[import_method], algorithm, customer_version,
                staged / "context", staged / "job.private", staged / "job.public"), check=True)
            state["job_public_sha256"] = hashlib.sha256((staged / "job.public").read_bytes()).hexdigest()
            managed.write_json(staged / "intent.json", state)
            managed.sync_directory(staged)
            managed.commit_custody_policy(root, policy)
            os.rename(staged, job)
            managed.sync_directory(imports)
        checkpoint("job")
        return description(job, state)


def activate(root, operation_id, envelope):
    valid_id(operation_id)
    envelope = Path(envelope)
    # Ciphertext is safe to transport, but bound its size before hashing or decryption.
    with envelope.open("rb") as source:
        wrapped = source.read(32769)
    if len(wrapped) > 32768:
        raise ValueError("wrapped import is too large")
    digest = hashlib.sha256(wrapped).hexdigest()
    with recipient_lock(root) as (root, imports):
        job = imports / operation_id
        managed.managed_directory(job, create=False)
        state = validate_job(root, job)
        cleanup_staging(job, ".unwrapping-", {"envelope", "credential", "receipt.json"})
        if state.get("cancelled"):
            raise ValueError("import operation was cancelled")
        if state.get("envelope_sha256") not in (None, digest):
            raise ValueError("import operation already accepted a different envelope")
        operation = root / "operations" / operation_id
        validate_import_operation(operation, state)
        selected = current(root)
        if selected not in (state["expected"], state["customer_version"]):
            raise ValueError("publication changed since import was approved")
        acknowledged = selected == state["customer_version"]
        if time.time() >= state["expires"] and not acknowledged:
            raise ValueError("import operation expired")
        reject_duplicate(root, operation_id, state["customer_version"])
        imported = job / "imported"
        credential = imported / "credential"
        existing = operation / "credential"
        if existing.exists() and not imported.exists():
            raise ValueError("imported credential has no retained packet receipt")
        if imported.exists():
            managed.managed_directory(imported, create=False)
            with managed.private_file(imported / "receipt.json") as source:
                if json.load(source)["envelope_sha256"] != digest:
                    raise ValueError("import operation already unwrapped a different envelope")
        elif not existing.exists():
            # Commit the verified credential and receipt together. A failed
            # authentication leaves the job available for a corrected packet.
            with tempfile.TemporaryDirectory(dir=job, prefix=".unwrapping-") as temp:
                staged = Path(temp)
                packet = staged / "envelope"
                with packet.open("xb") as saved:
                    os.chmod(packet, 0o600)
                    saved.write(wrapped)
                    saved.flush()
                    os.fsync(saved.fileno())
                subprocess.run(managed.custody_command(
                    state, "import-unwrap", job / "job.private", packet, job / "context",
                    state["customer_version"], staged / "credential"), check=True)
                packet.unlink()
                managed.write_json(staged / "receipt.json", dict(envelope_sha256=digest))
                managed.sync_directory(staged)
                os.rename(staged, imported)
                managed.sync_directory(job)
        checkpoint("packet")
        state["envelope_sha256"] = digest
        managed.write_json(job / "intent.json", state)
        checkpoint("unwrapped")
        try:
            result = managed.run(root, operation_id, state["algorithm"], state["provider"],
                                 state["client"], state["runtime_uid"], state["application_uid"],
                                 state["expected"], imported_credential=credential,
                                 imported_version=state["customer_version"], _namespace_locked=True,
                                 custody=state.get("custody", "single"), witness=state.get("witness"),
                                 verification=job / "verification" if state.get("custody") == "release" else None,
                                 verification_sha256=state.get("verification_sha256"))
        finally:
            # The operation's fsynced credential is the sole retained plaintext copy.
            if existing.exists():
                credential.unlink(missing_ok=True)
                managed.sync_directory(imported)
        checkpoint("activated")
        state["consumed"] = True
        managed.write_json(job / "intent.json", state)
        (job / "job.private").unlink(missing_ok=True)
        credential.unlink(missing_ok=True)
        if imported.exists():
            managed.sync_directory(imported)
        managed.sync_directory(job)
        checkpoint("consumed")
        return result


def list_jobs(root, page_size=50, page_token=None):
    """List committed import job IDs for the selected local recipient in lexical order."""
    if os.geteuid() != 0:
        raise ValueError("import administration requires the trusted root operator")
    if not 1 <= page_size <= 100:
        raise ValueError("page size must be between 1 and 100")
    root = Path(os.path.abspath(root))
    managed.managed_directory(root, create=False)
    with managed.namespace_lock(root):
        imports = root / "imports"
        if not os.path.lexists(imports) and page_token is None:
            return dict(operation_ids=[], next_page_token=None)
        managed.managed_directory(imports, create=False)
        with managed.private_file(imports / "recipient.json") as source:
            recipient = json.load(source)["recipient"]
        after = ""
        if page_token is not None:
            if len(page_token) > 256 or not re.fullmatch(r"[A-Za-z0-9_-]+", page_token):
                raise ValueError("invalid import page token")
            raw = base64.b64decode(page_token + "=" * (-len(page_token) % 4), altchars=b"-_", validate=True)
            owner, after = raw.decode("ascii").split(":", 1)
            valid_id(after)
            if owner != recipient:
                raise ValueError("import page token belongs to another recipient")
        def names(entries):
            for entry in entries:
                if entry.name in ("recipient.json", "imports.lock") or entry.name.startswith(".preparing-"):
                    continue
                valid_id(entry.name)
                if not entry.is_dir(follow_symlinks=False):
                    raise ValueError("invalid import job directory")
                if entry.name > after:
                    yield entry.name
        with os.scandir(imports) as entries:
            selected = heapq.nsmallest(page_size + 1, names(entries))
        token = None
        if len(selected) > page_size:
            selected.pop()
            raw = (recipient + ":" + selected[-1]).encode("ascii")
            token = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        return dict(operation_ids=selected, next_page_token=token)


def status(root, operation_id):
    """Inspect committed import state without resuming, publishing or cleaning the job."""
    valid_id(operation_id)
    if os.geteuid() != 0:
        raise ValueError("import administration requires the trusted root operator")
    root = Path(os.path.abspath(root))
    managed.managed_directory(root, create=False)
    with managed.namespace_lock(root):
        imports = root / "imports"
        job = imports / operation_id
        managed.managed_directory(imports, create=False)
        managed.managed_directory(job, create=False)
        state = validate_job(root, job)
        validate_import_operation(root / "operations" / operation_id, state)
        packet = job / "imported"
        if os.path.lexists(packet):
            managed.managed_directory(packet, create=False)
            with managed.private_file(packet / "receipt.json") as source:
                digest = json.load(source)["envelope_sha256"]
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("invalid retained packet receipt")
            if state.get("envelope_sha256") not in (None, digest):
                raise ValueError("import packet conflicts with committed intent")
        elif state.get("envelope_sha256"):
            raise ValueError("missing retained packet receipt")
        if state.get("cancelled"):
            phase = "cancelled"
        elif state.get("consumed"):
            phase = "consumed"
        elif os.path.lexists(packet):
            phase = "packet-received"
        else:
            phase = "created"
        return dict(operation_id=operation_id, algorithm=state["algorithm"],
                    customer_version=state["customer_version"], receipt_state=phase,
                    currently_published=current(root) == state["customer_version"],
                    expires=state["expires"], deadline_elapsed=time.time() >= state["expires"])


def cancel(root, operation_id):
    valid_id(operation_id)
    with recipient_lock(root) as (root, imports):
        job = imports / operation_id
        managed.managed_directory(job, create=False)
        state = validate_job(root, job)
        if current(root) == state["customer_version"] or state.get("consumed"):
            raise ValueError("an activated key must be retired through provider lifecycle")
        operation = root / "operations" / operation_id
        validate_import_operation(operation, state)
        if operation.exists() and (operation / "operation.json").exists():
            config = managed.configuration(operation)
            authority = operation / "authority"
            enrolled = []
            if os.path.lexists(authority):
                managed.managed_directory(authority, create=False)
                enrolled = [entry for entry in authority.iterdir()
                            if not entry.name.startswith(".enrolling-")]
            expected_version = state["customer_version"]
            if config.get("version") not in (None, expected_version):
                raise ValueError("recorded enrollment differs from the imported key")
            witness_enrolled = False
            if state.get("custody", "single") != "single":
                slot = Path(state["witness"]) / expected_version
                if os.path.lexists(slot):
                    managed.managed_directory(slot, create=False)
                    witness_enrolled = True
            if enrolled or witness_enrolled:
                if enrolled and (len(enrolled) != 1 or enrolled[0].name != expected_version):
                    raise ValueError("actual enrollment differs from the imported key")
                if enrolled:
                    managed.managed_directory(enrolled[0], create=False)
                subprocess.run(managed.custody_command(state, "disable", authority,
                                                       expected_version), check=True)
                # Keep the witness tombstone when enrollment stopped before a local
                # slot existed. The retained import still reserves this version.
                if enrolled:
                    config["version"] = expected_version
                else:
                    config["cancelled_witness_only"] = True
                    (operation / "credential").unlink(missing_ok=True)
                    managed.sync_directory(operation)
                config.pop("cancelled_unenrolled", None)
            elif config.get("version"):
                raise ValueError("recorded enrollment is missing; restore it before cancellation")
            else:
                config["cancelled_unenrolled"] = True
                (operation / "credential").unlink(missing_ok=True)
                managed.sync_directory(operation)
            managed.write_json(operation / "operation.json", config)
        state["cancelled"] = True
        managed.write_json(job / "intent.json", state)
        (job / "job.private").unlink(missing_ok=True)
        (job / "imported" / "credential").unlink(missing_ok=True)
        if (job / "imported").exists():
            managed.sync_directory(job / "imported")
        managed.sync_directory(job)
        return dict(cancelled=True, operation_id=operation_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    new = sub.add_parser("create")
    new.add_argument("root", type=Path)
    new.add_argument("operation_id")
    new.add_argument("algorithm", choices=sender_publication.SIZES)
    new.add_argument("customer_version")
    new.add_argument("--provider", required=True)
    new.add_argument("--client", required=True)
    new.add_argument("--runtime-uid", type=int, required=True)
    new.add_argument("--application-uid", type=int, required=True)
    new.add_argument("--expected", required=True)
    new.add_argument("--ttl", type=int, default=86400)
    new.add_argument("--import-method", choices=("hpke", "rsa-oaep-3072-sha256", "rsa-oaep-3072-sha256-aes256-kwp"), default="hpke")
    new.add_argument("--custody", choices=("single", "guarded", "release"), default="single")
    new.add_argument("--witness", type=Path)
    new.add_argument("--verification", type=Path)
    finish = sub.add_parser("activate")
    finish.add_argument("root", type=Path)
    finish.add_argument("operation_id")
    finish.add_argument("envelope", type=Path)
    abort = sub.add_parser("cancel")
    abort.add_argument("root", type=Path)
    abort.add_argument("operation_id")
    inspect = sub.add_parser("status", help="inspect the retained job receipt and current publication")
    inspect.add_argument("root", type=Path)
    inspect.add_argument("operation_id")
    listing = sub.add_parser("list", help="list import job IDs for one recipient")
    listing.add_argument("root", type=Path)
    listing.add_argument("--page-size", type=int, default=50)
    listing.add_argument("--page-token")
    values = vars(parser.parse_args())
    function = {"create": create, "activate": activate, "cancel": cancel, "status": status, "list": list_jobs}[values.pop("command")]
    print(json.dumps(function(**values), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"import failed: {error}")
