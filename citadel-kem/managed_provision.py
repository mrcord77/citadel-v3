"""Resume operator-managed KEM provisioning and publish a verified recipient key."""
import argparse
from contextlib import contextmanager
import fcntl
import http.client
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

import sender_publication


def checkpoint(stage):
    """A durable stage boundary, also used by the interruption qualification."""
    return None


def managed_directory(path, mode=0o711, create=True):
    if create:
        try:
            path.mkdir(mode=mode)
            os.chmod(path, mode)
            sync_directory(path.parent)
        except FileExistsError:
            pass
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError(f"expected root-owned directory without shared write access: {path}")


def private_file(path, mode="rb", owner=0):
    flags = os.O_RDONLY if mode == "rb" else os.O_WRONLY | os.O_APPEND | os.O_CREAT
    descriptor = os.open(path, flags | os.O_NOFOLLOW, 0o600)
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o077 or info.st_nlink != 1:
        os.close(descriptor)
        raise ValueError(f"expected private regular file: {path}")
    return os.fdopen(descriptor, mode)


def validate_operation(operation, require_active=True):
    root = operation.parent.parent
    for directory in (root, root / "operations", root / "publication", operation):
        managed_directory(directory, create=False)
    config = configuration(operation)
    policy = custody_policy(root, config.get("custody", "single"), config.get("witness"))
    if config.get("witness_id") != policy.get("witness_id"):
        raise ValueError("operation witness differs from retained custody")
    if config.get("version"):
        if not re.fullmatch(re.escape(config["algorithm"]) + r"-[0-9a-f]{64}", config["version"]):
            raise ValueError("invalid persisted version")
        with version_state(operation, config) as active:
            if not active:
                if require_active:
                    raise ValueError("version was retired in retained custody")
                return config
        managed_directory(operation / "authority", create=False)
        with private_file(operation / "credential", owner=config["runtime_uid"]):
            pass
    return config



def trusted_marker(path, expected=None):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022 or info.st_nlink != 1):
            raise ValueError("invalid operator-controlled lifecycle marker")
        data = source.read(129)
        if len(data) > 128 or (expected is not None and data != expected):
            raise ValueError("lifecycle guard differs from retained witness")


@contextmanager
def version_state(operation, config):
    """Lock witness before local authority, matching the provider lock order."""
    version = config["version"]
    roots = []
    if config.get("custody", "single") != "single":
        roots.append((Path(config["witness"]), "witness:" + config["witness_id"]))
    roots.append((operation / "authority",
                  "local:" + config["witness_id"] if roots else None))
    descriptors = []
    try:
        for root, role in roots:
            slot = root / version
            managed_directory(slot, create=False)
            descriptor = os.open(slot, os.O_DIRECTORY | os.O_NOFOLLOW)
            descriptors.append(descriptor)
            fcntl.flock(descriptor, fcntl.LOCK_SH)
            if role is not None:
                trusted_marker(slot / "guard", role.encode("ascii"))
            elif os.path.lexists(slot / "guard"):
                raise ValueError("single-authority operation has a guarded enrollment")
            try:
                trusted_marker(slot / "active", b"")
            except FileNotFoundError:
                yield False
                return
        yield True
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def current_publication(publication):
    path = publication / "current.json"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return "none"
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1:
        raise ValueError("invalid publication file")
    return sender_publication.read_publication(publication)["version"]


def sync_directory(directory):
    descriptor = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_json(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as staged:
        try:
            staged.write((json.dumps(value, sort_keys=True) + "\n").encode())
            staged.flush()
            os.fchmod(staged.fileno(), 0o600)
            os.fsync(staged.fileno())
            os.replace(staged.name, path)
            sync_directory(path.parent)
        finally:
            Path(staged.name).unlink(missing_ok=True)



def custody_policy(root, custody="single", witness=None):
    if custody not in ("single", "guarded", "release"):
        raise ValueError("invalid custody profile")
    if (custody == "single") != (witness is None):
        raise ValueError("guarded and release custody require an explicit witness")
    proposed = dict(custody=custody)
    if witness is not None:
        witness = Path(os.path.abspath(witness))
        managed_directory(witness, create=False)
        descriptor = os.open(witness / "witness-id", os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as source:
            info = os.fstat(source.fileno())
            value = source.read(65).decode("ascii")
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                    or not re.fullmatch(r"[0-9a-f]{64}", value)):
                raise ValueError("invalid trusted witness identity")
        proposed.update(witness=str(witness), witness_id=value)
    policy = root / "custody.json"
    if os.path.lexists(policy):
        with private_file(policy) as source:
            if json.load(source) != proposed:
                raise ValueError("recipient custody differs from its retained policy")
    else:
        for parent, filename in ((root / "operations", "operation.json"),
                                 (root / "imports", "intent.json")):
            if not parent.exists():
                continue
            managed_directory(parent, create=False)
            for directory in parent.iterdir():
                if directory.name.startswith(".") or not directory.is_dir():
                    continue
                managed_directory(directory, create=False)
                path = directory / filename
                if not path.exists():
                    if custody != "single":
                        raise ValueError("existing recipient requires an explicit custody migration")
                    continue
                with private_file(path) as source:
                    retained = json.load(source)
                if retained.get("custody", "single") != "single":
                    raise ValueError("retained elevated custody is missing its recipient policy")
                if custody != "single":
                    raise ValueError("existing recipient requires an explicit custody migration")
    return proposed


def commit_custody_policy(root, policy):
    if policy["custody"] != "single":
        write_json(root / "custody.json", policy)



def custody_command(config, command, *arguments):
    custody = config.get("custody", "single")
    result = [config["provider"], command if custody == "single" else command + "-" + custody]
    result.extend(map(str, arguments))
    if custody != "single":
        result.append(config["witness"])
    return result


def verification_files(directory):
    result = {}
    for name in ("public", "ciphertext", "sender-secret", "record"):
        with private_file(Path(directory) / name) as source:
            data = source.read(32769)
        if not data or len(data) > 32768:
            raise ValueError("invalid retained verification fixture")
        result[name] = data
    if len(result["sender-secret"]) != 32:
        raise ValueError("invalid verification shared secret")
    return result


def verification_digest(files):
    digest = hashlib.sha256()
    for name, data in sorted(files.items()):
        digest.update(name.encode() + b"\0" + len(data).to_bytes(8, "big") + data)
    return digest.hexdigest()


def request(endpoint, version, operation, body=None):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(5)
        stream.connect(str(endpoint))
        method = "GET" if body is None else "POST"
        payload = body or b""
        header = (f"{method} /v1/kem/{version}/{operation} HTTP/1.1\r\n"
                  f"Host: localhost\r\nConnection: close\r\nContent-Length: {len(payload)}\r\n\r\n")
        stream.sendall(header.encode("ascii") + payload)
        with http.client.HTTPResponse(stream) as response:
            response.begin()
            if response.status != 200:
                raise ValueError(f"{operation} returned HTTP {response.status}")
            return response.read(16385)


def drop_identity(uid):
    os.setgroups([])
    os.setgid(uid)
    os.setuid(uid)


def configuration(operation):
    with private_file(operation / "operation.json") as source:
        return json.load(source)


def serve(operation):
    config = validate_operation(operation)
    with private_file(operation / "service.lock", "ab") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        endpoint = operation / "socket"
        endpoint.unlink(missing_ok=True)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(endpoint))
            os.chmod(endpoint, 0o600)
            os.chown(endpoint, config["application_uid"], config["application_uid"])
            listener.listen()
            # The bootstrap duplicates the inherited listener before dropping root.
            bootstrap = ("import os,sys;os.dup2(int(sys.argv[1]),3,inheritable=True);"
                         "os.setgroups([]);os.setgid(int(sys.argv[2]));os.setuid(int(sys.argv[2]));"
                         "os.execv(sys.argv[3],sys.argv[3:])")
            command = [sys.executable, "-c", bootstrap, str(listener.fileno()),
                       str(config["runtime_uid"])] + custody_command(
                           config, "serve", config["algorithm"], operation / "credential",
                           operation / "authority", config["application_uid"])
            child = subprocess.Popen(command, pass_fds=(listener.fileno(),))
            def terminate(signum, frame):
                child.terminate()
            signal.signal(signal.SIGTERM, terminate)
            signal.signal(signal.SIGINT, terminate)
            result = child.wait()
            if result:
                raise subprocess.CalledProcessError(result, command)


def ensure(operation):
    # A separate supervisor holds service.lock throughout the provider lifetime.
    validate_operation(operation)
    with private_file(operation / "service.log", "ab") as log:
        subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--serve-operation", str(operation)],
                         stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                         start_new_session=True, close_fds=True)


def probe(operation, functional=True):
    config = configuration(operation)
    fixture = None
    if functional and config.get("custody") == "release":
        fixture = verification_files(config["verification"])
        if verification_digest(fixture) != config["verification_sha256"]:
            raise ValueError("verification fixture differs from committed receipt")
    os.umask(0o077)
    drop_identity(config["application_uid"])
    endpoint = operation / "socket"
    public = request(endpoint, config["version"], "public-key")
    if sender_publication.identity(config["algorithm"], public) != config["version"]:
        raise ValueError("provider identity differs from enrolled version")
    if not functional:
        return
    with tempfile.TemporaryDirectory() as workspace:
        directory = Path(workspace)
        if fixture is None:
            (directory / "public").write_bytes(public)
            subprocess.run([config["client"], config["algorithm"], workspace], check=True)
        else:
            if fixture["public"] != public:
                raise ValueError("verification fixture public key differs from provider")
            for name, data in fixture.items():
                (directory / name).write_bytes(data)
        secret = request(endpoint, config["version"], "decapsulate",
                         (directory / "ciphertext").read_bytes())
        if len(secret) != 32 or secret != (directory / "sender-secret").read_bytes():
            raise ValueError("independent shared secrets differ")
        (directory / "recipient-secret").write_bytes(secret)
        subprocess.run([config["client"], "open", workspace], check=True)


def wait_ready(operation):
    for attempt in range(50):
        result = subprocess.run([sys.executable, str(Path(__file__).resolve()),
                                 "--probe-operation", str(operation), "--public-only"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode == 0:
            return
        time.sleep(0.1)
    raise ValueError("provider did not become ready; inspect service.log")


@contextmanager
def namespace_lock(root):
    descriptor = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def run(root, operation_id, algorithm, provider, client, runtime_uid, application_uid, expected,
        imported_credential=None, imported_version=None, _namespace_locked=False,
        custody="single", witness=None, verification=None, verification_sha256=None):
    if _namespace_locked:
        return _run(root, operation_id, algorithm, provider, client, runtime_uid, application_uid,
                    expected, imported_credential, imported_version, custody, witness,
                    verification, verification_sha256)
    if os.geteuid() != 0:
        raise ValueError("provisioning requires the trusted root operator")
    root = Path(os.path.abspath(root))
    managed_directory(root)
    with namespace_lock(root):
        return _run(root, operation_id, algorithm, provider, client, runtime_uid, application_uid,
                    expected, imported_credential, imported_version, custody, witness,
                    verification, verification_sha256)


def _run(root, operation_id, algorithm, provider, client, runtime_uid, application_uid, expected,
         imported_credential=None, imported_version=None, custody="single", witness=None,
         verification=None, verification_sha256=None):
    if os.geteuid() != 0:
        raise ValueError("provisioning requires the trusted root operator")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", operation_id):
        raise ValueError("invalid operation ID")
    if algorithm not in sender_publication.SIZES:
        raise ValueError("unsupported algorithm")
    if runtime_uid <= 0 or application_uid <= 0 or runtime_uid == application_uid:
        raise ValueError("use distinct non-root runtime and application UIDs")
    root = Path(os.path.abspath(root))
    managed_directory(root)
    policy = custody_policy(root, custody, witness)
    if custody == "release" and (verification is None or verification_sha256 is None):
        raise ValueError("release custody requires a retained verification fixture")
    if imported_version is None and os.path.lexists(root / "imports" / operation_id):
        raise ValueError("operation ID is reserved by customer import")
    operations = root / "operations"
    managed_directory(operations)
    publication = root / "publication"
    managed_directory(publication, 0o755)
    operation = operations / operation_id
    managed_directory(operation)
    sync_directory(root.parent)
    sync_directory(root)
    sync_directory(operations)
    proposed = dict(algorithm=algorithm, provider=str(Path(provider).resolve()),
                    client=str(Path(client).resolve()), runtime_uid=runtime_uid,
                    application_uid=application_uid, expected=expected)
    if custody != "single":
        proposed.update(policy)
    if custody == "release":
        proposed.update(verification=str(Path(verification).resolve()),
                        verification_sha256=verification_sha256)
        files = verification_files(verification)
        if verification_digest(files) != verification_sha256:
            raise ValueError("verification fixture differs from committed receipt")
        if sender_publication.identity(algorithm, files["public"]) != imported_version:
            raise ValueError("verification fixture differs from imported key")
    if imported_version is not None:
        if not re.fullmatch(re.escape(algorithm) + r"-[0-9a-f]{64}", imported_version):
            raise ValueError("invalid imported version")
        proposed["imported_version"] = imported_version
    elif imported_credential is not None:
        raise ValueError("imported credential requires a pinned version")
    with private_file(operation / "operation.lock", "ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = operation / "operation.json"
        if state.exists():
            config = configuration(operation)
            if any(config.get(key) != value for key, value in proposed.items()):
                raise ValueError("operation ID already belongs to different arguments")
        else:
            if any(entry.name != "operation.lock" for entry in operation.iterdir()):
                raise ValueError("operation state is missing; restore the retained state before retrying")
            config = proposed
            commit_custody_policy(root, policy)
            write_json(state, config)
        current = current_publication(publication)
        if current != expected and current != config.get("version"):
            raise ValueError("publication changed since the approved operation")
        if config.get("complete") and current != config.get("version"):
            raise ValueError("completed operation has been superseded")
        checkpoint("intent")
        credential = operation / "credential"
        authority = operation / "authority"
        if credential.is_symlink() or authority.is_symlink():
            raise ValueError("managed credential and authority must not be symlinks")
        if (config.get("credential_ready") or config.get("version") or authority.exists()) and not credential.exists():
            raise ValueError("persisted credential is missing; restore it before retrying")
        if not credential.exists():
            with tempfile.NamedTemporaryFile(dir=operation, delete=False) as staged:
                try:
                    if imported_version is None:
                        subprocess.run(custody_command(config, "generate", algorithm),
                                       stdout=staged, check=True)
                    else:
                        if imported_credential is None:
                            raise ValueError("imported credential is unavailable")
                        with private_file(Path(imported_credential)) as source:
                            material = source.read(4097)
                            if len(material) > 4096:
                                raise ValueError("imported credential is too large")
                            staged.write(material)
                    staged.flush()
                    os.fchmod(staged.fileno(), 0o400)
                    os.fchown(staged.fileno(), runtime_uid, runtime_uid)
                    os.fsync(staged.fileno())
                    os.replace(staged.name, credential)
                    sync_directory(operation)
                finally:
                    Path(staged.name).unlink(missing_ok=True)
        with private_file(credential, owner=runtime_uid):
            pass
        config["credential_ready"] = True
        write_json(state, config)
        checkpoint("credential")
        if config.get("version") and not authority.exists():
            raise ValueError("persisted authority is missing; restore it before retrying")
        managed_directory(authority, 0o755)
        sync_directory(operation)
        enrolled = [entry for entry in authority.iterdir() if not entry.name.startswith(".enrolling-")]
        if not enrolled and config.get("version"):
            raise ValueError("persisted enrollment is missing; restore it before retrying")
        if not enrolled:
            subprocess.run(custody_command(config, "enroll", algorithm, credential, authority),
                           stdout=subprocess.DEVNULL, check=True)
            enrolled = [entry for entry in authority.iterdir() if not entry.name.startswith(".enrolling-")]
        if len(enrolled) != 1 or not (enrolled[0] / "active").is_file():
            raise ValueError("operation authority has an unexpected or disabled version")
        version = enrolled[0].name
        if imported_version is not None and version != imported_version:
            raise ValueError("enrolled key differs from approved imported version")
        if not re.fullmatch(re.escape(algorithm) + r"-[0-9a-f]{64}", version):
            raise ValueError("invalid enrolled version")
        managed_directory(enrolled[0], create=False)
        active = (enrolled[0] / "active").lstat()
        if not stat.S_ISREG(active.st_mode) or active.st_uid != 0 or active.st_mode & 0o022:
            raise ValueError("invalid active marker")
        if "version" in config and config["version"] != version:
            raise ValueError("enrolled version differs from operation")
        config["version"] = version
        write_json(state, config)
        checkpoint("enrolled")
        with version_state(operation, config) as active:
            if not active:
                raise ValueError("version was retired in retained custody")
            ensure(operation)
            wait_ready(operation)
            checkpoint("started")
            subprocess.run([sys.executable, str(Path(__file__).resolve()), "--probe-operation", str(operation)], check=True)
            checkpoint("verified")
            current = current_publication(publication)
            if current != version:
                # Fetch as the authorized workload, then publish in the root-owned directory.
                subprocess.run([sys.executable, str(Path(__file__).resolve()), "--publish-operation", str(operation)], check=True)
            sync_directory(publication)
            checkpoint("published")
            config["complete"] = True
            write_json(state, config)
            checkpoint("complete")
            return config

def publish_operation(operation):
    config = configuration(operation)
    # The library needs to fetch with the application identity, while the root
    # parent owns publication. Return only the public key across the pipe.
    public = subprocess.check_output([sys.executable, str(Path(__file__).resolve()),
                                      "--fetch-public", str(operation)])
    if sender_publication.identity(config["algorithm"], public) != config["version"]:
        raise ValueError("provider public key changed")
    # The same publication primitive accepts an already verified public key.
    sender_publication.publish_verified(operation.parent.parent / "publication", config["algorithm"],
                                        config["version"], public, config["expected"])


def recover(root):
    root = Path(os.path.abspath(root))
    for directory in (root, root / "operations", root / "publication"):
        managed_directory(directory, create=False)
    published = current_publication(root / "publication")
    recovered = set()
    for operation in sorted((root / "operations").iterdir()):
        managed_directory(operation, create=False)
        if not (operation / "operation.json").is_file():
            if any(entry.name != "operation.lock" for entry in operation.iterdir()):
                raise ValueError(f"recorded operation state is missing: {operation.name}")
            print("skipped", operation.name, "no durable intent")
            continue
        config = validate_operation(operation, require_active=False)
        version = config.get("version")
        if not version:
            print("skipped", operation.name, "unenrolled or retired")
            continue
        with version_state(operation, config) as active:
            if not active:
                print("skipped", operation.name, "retired in retained custody")
                continue
            ensure(operation)
            wait_ready(operation)
            recovered.add(version)
            print("recovered", operation.name, version)
    if published != "none" and published not in recovered:
        raise ValueError("published version has no active recovered operation")


def main():
    if len(sys.argv) >= 3 and sys.argv[1] in ("--serve-operation", "--probe-operation", "--publish-operation", "--fetch-public", "--recover"):
        operation = Path(os.path.abspath(sys.argv[2]))
        if sys.argv[1] == "--serve-operation":
            serve(operation)
        elif sys.argv[1] == "--probe-operation":
            probe(operation, "--public-only" not in sys.argv[3:])
        elif sys.argv[1] == "--publish-operation":
            publish_operation(operation)
        elif sys.argv[1] == "--fetch-public":
            config = validate_operation(operation)
            drop_identity(config["application_uid"])
            sys.stdout.buffer.write(request(operation / "socket", config["version"], "public-key"))
        else:
            recover(operation)
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("operation_id")
    parser.add_argument("algorithm", choices=sender_publication.SIZES)
    parser.add_argument("--provider", required=True)
    parser.add_argument("--client", required=True)
    parser.add_argument("--runtime-uid", required=True, type=int)
    parser.add_argument("--application-uid", required=True, type=int)
    parser.add_argument("--expected", required=True)
    arguments = vars(parser.parse_args())
    print(json.dumps(run(**arguments), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, http.client.HTTPException) as error:
        sys.exit(f"provisioning failed: {error}")
