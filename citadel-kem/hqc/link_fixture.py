"""Test-only certificate enrollment and socket activation for the KEM link."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys


def openssl(*args):
    result = subprocess.run(
        ["openssl", *args], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True
    )
    if result.returncode:
        raise RuntimeError(
            "openssl fixture setup: " + result.stderr.strip().replace("\n", " ")[:800]
        )


def csr(folder, name, uid):
    folder.mkdir(mode=0o755)
    openssl(
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-subj",
        f"/CN={name}",
        "-keyout",
        folder / "key",
        "-out",
        folder / "request",
    )
    (folder / "key").chmod(0o400)
    os.chown(folder / "key", uid, uid)
    return (folder / "request").read_text()


def fingerprint(cert):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()


@contextmanager
def running(service, uid, listener, args):
    fd = listener.fileno()
    boot = "import sys,os;os.dup2(int(sys.argv[1]),3,inheritable=True);os.set_inheritable(3,True);os.execvp(sys.argv[2],sys.argv[2:])"
    cmd = [
        sys.executable,
        "-c",
        boot,
        str(fd),
        "setpriv",
        f"--reuid={uid}",
        f"--regid={uid}",
        "--clear-groups",
        service,
        *args,
    ]
    proc = subprocess.Popen(cmd, pass_fds=(fd,))
    try:
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=10)


@contextmanager
def listener(family, address):
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind(address)
        sock.listen()
        if family == socket.AF_UNIX:
            Path(address).chmod(0o666)
        yield sock


def start_server(stack, service, folder, uid, provider_socket, address, cert, ca, peer):
    (folder / "cert").write_text(cert)
    (folder / "ca").write_text(ca)
    sock = stack.enter_context(listener(socket.AF_INET, address))
    stack.enter_context(
        running(
            service,
            uid,
            sock,
            [
                "link-server",
                provider_socket,
                folder / "ca",
                folder / "cert",
                folder / "key",
                peer,
            ],
        )
    )
    return sock.getsockname()[1]
