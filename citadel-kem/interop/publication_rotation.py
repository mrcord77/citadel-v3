import base64
import hashlib
import json
import sys
import os
from pathlib import Path
import socket
import subprocess
import tempfile
from contextlib import ExitStack
import check

check.SERVER, client, publisher = sys.argv[1:4]

def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)

class Version:
    def __init__(self, stack, root, label, algorithm, authority):
        self.directory = root / label
        self.directory.mkdir(mode=0o755)
        self.seed = self.directory / "credential"
        with os.fdopen(os.open(self.seed, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            run(check.SERVER, "generate", algorithm, stdout=file)
        self.seed.chmod(0o400)
        os.chown(self.seed, check.RUNTIME, check.RUNTIME)
        self.id = subprocess.check_output([check.SERVER, "enroll", algorithm, self.seed, authority], text=True).strip()
        self.socket = self.directory / "socket"
        self.listener = stack.enter_context(socket.socket(socket.AF_UNIX))
        self.listener.bind(str(self.socket))
        self.socket.chmod(0o666)
        self.listener.listen()
        self.args = (self.listener, algorithm, self.seed, authority)
        self.process = check.start(*self.args)
        stack.callback(self.stop)
        public = check.request(self.socket, self.id, "public-key")
        assert self.id == algorithm + "-" + hashlib.sha256(public).hexdigest()
        (self.directory / "public").write_bytes(public)
        run(client, algorithm, self.directory)
        self.ciphertext = (self.directory / "ciphertext").read_bytes()

    def stop(self):
        self.process.terminate()
        self.process.wait(timeout=5)

    def verify(self):
        secret = check.request(self.socket, self.id, "decapsulate", self.ciphertext)
        assert len(secret) == 32
        (self.directory / "recipient-secret").write_bytes(secret)
        run(client, "open", self.directory)

    def denied(self):
        check.request(self.socket, self.id, "decapsulate", self.ciphertext, status=403)

for algorithm in ("xwing", "ml-kem-768", "ml-kem-1024"):
    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        root = Path(temp)
        root.chmod(0o711)
        authority = root / "authority"
        authority.mkdir(mode=0o755)
        old = Version(stack, root, "old", algorithm, authority)
        publication = root / "sender"
        publication.mkdir()
        os.chown(publication, check.APPLICATION, check.APPLICATION)

        def command(version, expected, endpoint=None):
            return check.as_uid(check.APPLICATION, sys.executable, publisher, publication,
                                endpoint or version.socket, algorithm, version.id, "--expected", expected)

        def sender_message(version):
            record = json.loads((publication / "current.json").read_bytes())
            public = base64.b64decode(record["public_key"], validate=True)
            assert record["algorithm"] == algorithm
            assert record["version"] == version.id == algorithm + "-" + hashlib.sha256(public).hexdigest()
            (version.directory / "public").write_bytes(public)
            run(client, algorithm, version.directory)
            version.ciphertext = (version.directory / "ciphertext").read_bytes()
            version.verify()

        run(*command(old, "none"))
        sender_message(old)
        new = Version(stack, root, "new", algorithm, authority)
        assert old.id != new.id
        previous = (publication / "current.json").read_bytes()
        assert subprocess.run(command(new, old.id, old.socket)).returncode != 0
        assert (publication / "current.json").read_bytes() == previous
        competing = [subprocess.Popen(command(new, old.id)) for _ in range(2)]
        assert sorted(proc.wait(timeout=10) for proc in competing) == [0, 1]
        current = (publication / "current.json").read_bytes()
        assert subprocess.run(command(old, old.id)).returncode != 0
        assert (publication / "current.json").read_bytes() == current
        old.verify()
        sender_message(new)
        run(check.SERVER, "disable", authority, old.id)
        old.denied()
        new.verify()
        old.stop()
        new.stop()
        old.process = check.start(*old.args)
        new.process = check.start(*new.args)
        old.denied()
        new.verify()
        sender_message(new)
        print("PUBLICATION_PASS", algorithm, "both_active=true old_denied=true new_exact_after_service_restart=true", flush=True)
