"""Linux integration test. Run as root on a disposable host to exercise distinct UIDs."""
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

RUNTIME, APPLICATION, OTHER = 49051, 49052, 49053


def as_uid(uid, *cmd):
    return ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups", *cmd]


def start(listener, algorithm, seed, authority):
    # dup2 in the intermediate process, so the service receives the same fd as systemd.
    command = as_uid(RUNTIME, SERVER, "serve", algorithm, seed, authority, str(APPLICATION))
    bootstrap = "import os,sys;os.dup2(int(sys.argv[1]),3,inheritable=True);os.set_inheritable(3,True);os.execvp(sys.argv[2],sys.argv[2:])"
    return subprocess.Popen([sys.executable, "-c", bootstrap, str(listener.fileno()), *command],
                            pass_fds=(listener.fileno(),))


def request(sock, version, op, body=None, uid=APPLICATION, status=200):
    cmd = ["curl", "-sS", "--max-time", "5", "--unix-socket", str(sock), "-w", "%{http_code}"]
    if body is not None:
        cmd += ["--data-binary", "@-"]
    out = subprocess.check_output(as_uid(uid, *cmd, f"http://localhost/v1/kem/{version}/{op}"), input=body)
    assert int(out[-3:]) == status, (op, out[-3:], status)
    return out[:-3]


def exercise(base, algorithm, pk_size, ct_size):
    base.mkdir(mode=0o755)
    seed, auth, sock = base / "credential", base / "authority", base / "socket"
    auth.mkdir(mode=0o755)
    # An operator supplies a one-version read-only credential to the service.
    with os.fdopen(os.open(seed, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as out:
        subprocess.run([SERVER, "generate", algorithm], stdout=out, check=True)
    seed.chmod(0o400)
    os.chown(seed, RUNTIME, RUNTIME)
    enroll = [SERVER, "enroll", algorithm, seed, auth]
    version = subprocess.check_output(enroll, text=True).strip()
    assert subprocess.run(as_uid(APPLICATION, "test", "-r", seed)).returncode != 0
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(sock))
        sock.chmod(0o666)  # Any test UID can connect; the provider must check the actual peer.
        listener.listen()
        proc = start(listener, algorithm, seed, auth)
        try:
            public = request(sock, version, "public-key")
            assert len(public) == pk_size and version == algorithm + "-" + hashlib.sha256(public).hexdigest()
            workspace = base / "client"
            workspace.mkdir(mode=0o700)
            (workspace / "public").write_bytes(public)
            request(sock, version, "public-key", uid=OTHER, status=403)
            request(sock, version, "export", status=404)
            for _ in range(4):
                subprocess.run([CLIENT, algorithm, workspace], check=True)
                ct = (workspace / "ciphertext").read_bytes()
                assert len(ct) == ct_size
                request(sock, version, "decapsulate", ct, uid=OTHER, status=403)
                request(sock, version, "decapsulate", ct[:-1], status=400)
                ss = request(sock, version, "decapsulate", ct)
                assert len(ss) == 32
                (workspace / "recipient-secret").write_bytes(ss)
                subprocess.run([CLIENT, "open", workspace], check=True)
            assert subprocess.run(as_uid(APPLICATION, SERVER, "disable", auth, version)).returncode != 0
            assert subprocess.run(as_uid(RUNTIME, SERVER, "disable", auth, version)).returncode != 0
            for _ in range(2):
                subprocess.run([SERVER, "disable", auth, version], check=True)
            # Even a new ciphertext generated with the retained public key is refused.
            subprocess.run([CLIENT, algorithm, workspace], check=True)
            fresh = (workspace / "ciphertext").read_bytes()
            request(sock, version, "decapsulate", fresh, status=403)
            proc.terminate()
            proc.wait(timeout=5)
            proc = start(listener, algorithm, seed, auth)
            request(sock, version, "decapsulate", fresh, status=403)
            assert subprocess.run(enroll).returncode != 0
            print(f"PASS {algorithm} pk={pk_size} ct={ct_size} secret=32 exact_messages=4 "
                  "wrong_uid=denied private_seed=denied disable=durable", flush=True)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    SERVER, CLIENT = map(os.path.abspath, sys.argv[1:3])
    assert os.geteuid() == 0, "requires distinct Linux uids"
    os.umask(0o022)
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp)
        base.chmod(0o711)
        cases = [("xwing", 1216, 1120), ("ml-kem-768", 1184, 1088), ("ml-kem-1024", 1568, 1568)]
        if sys.argv[3:] == ["--hqc"]:
            cases = [("hqc-1-v5.1", 2241, 4433)]
        elif sys.argv[3:]:
            raise SystemExit("unknown interop option")
        for algo, pk, ct in cases:
            exercise(base / algo, algo, pk, ct)
