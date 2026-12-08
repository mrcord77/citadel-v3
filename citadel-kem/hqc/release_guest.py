"""Test-only fixed-route bridge between the API kernel and a provider guest."""

from collections import deque
import contextlib
import http.server
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import threading

from dual_custody import check


class Guest:
    def __init__(self, image, network_ports=None, role=None):
        if role not in (None, 'x', 'h'):
            raise ValueError('unknown provider role')
        self.role = role
        self.network_ports = network_ports
        self.image = image
        self.lock = threading.Lock()
        self.first_ciphertexts = {}

    def __enter__(self):
        bios = Path(os.environ["QEMU_BIOS_DIR"])
        self.p = subprocess.Popen(
            [
                os.environ["QEMU"],
                "-machine",
                "pc,accel=tcg",
                "-cpu",
                "max",
                "-smp",
                "2",
                "-m",
                "768M",
                "-L",
                str(bios),
                "-bios",
                str(bios / "bios-256k.bin"),
                "-nodefaults",
                *(["-global", "virtio-net-pci.romfile="] if self.network_ports else []),
                "-nic",
                (
                    "user,model=virtio-net-pci,restrict=on,"
                    + ",".join(
                        f"hostfwd=tcp:127.0.0.1:{port}-:{15443 + i}"
                        for i, port in enumerate(self.network_ports)
                        if self.role is None or self.role == ('x', 'h')[i]
                    )
                )
                if self.network_ports
                else "none",
                "-display",
                "none",
                "-serial",
                "stdio",
                "-monitor",
                "none",
                "-no-reboot",
                "-kernel",
                os.environ["KERNEL"],
                "-initrd",
                self.image,
                "-append",
                "console=ttyS0 rdinit=/init panic=-1 quiet"
                + (" citadel_link_test=1" if self.network_ports else "")
                + (f" citadel_provider_role={self.role}" if self.role else ""),
            ],
            stdin=-1,
            stdout=-1,
            stderr=-2,
            text=True,
        )
        try:
            boot = self.line("READY ")
            local = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            assert boot != local
            self.boot_id = boot
            print(json.dumps(dict(provider_guest=boot, api_kernel=local)), flush=True)
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def line(self, prefix):
        recent = deque(maxlen=5)
        while line := self.p.stdout.readline():
            recent.append(line.strip()[:240])
            if line.startswith(prefix):
                return line.strip()[len(prefix) :]
            if line.startswith("ERROR "):
                raise RuntimeError(line.strip())
        raise RuntimeError(f"provider guest console closed: {list(recent)}")

    def call(self, *args):
        with self.lock:
            self.p.stdin.write(json.dumps(args) + "\n")
            self.p.stdin.flush()
            return json.loads(self.line("RESULT "))

    @contextlib.contextmanager
    def provider(self, base, witness, algo, uid, service):
        name = base.name
        version = self.call("version", name)
        base.mkdir(mode=0o755)
        path = base / "socket"
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def forward(self, op):
                peer = self.connection.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, 12
                )
                if (
                    struct.unpack("3i", peer)[1] != check.APPLICATION
                    or self.path != f"/v1/kem/{version}/{op}"
                ):
                    self.send_error(403)
                    return
                n = int(self.headers.get("content-length", "0"))
                if n < 0 or n > 4433:
                    self.send_error(400)
                    return
                payload = self.rfile.read(n)
                if op == "decapsulate":
                    owner.first_ciphertexts.setdefault(name, payload)
                code, body = owner.call("use", name, op, payload.hex())
                raw = bytes.fromhex(body)
                if op == "decapsulate":
                    print(
                        json.dumps(dict(provider=name, operation=op, status=code)),
                        flush=True,
                    )
                # Tokio can cancel the other component request after its peer denies.
                try:
                    self.send_response(code)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                except BrokenPipeError:
                    pass

            def do_GET(self):
                self.forward("public-key")

            def do_POST(self):
                self.forward("decapsulate")

            def log_message(self, *_):
                pass

        with socketserver.UnixStreamServer(str(path), Handler) as relay:
            path.chmod(0o666)
            thread = threading.Thread(target=relay.serve_forever, daemon=True)
            thread.start()
            try:
                yield (
                    path,
                    version,
                    lambda disabled=False: self.call("restore", name, disabled),
                )
            finally:
                relay.shutdown()
                thread.join()

    def __exit__(self, *_):
        if self.p.poll() is not None:
            return
        self.p.terminate()
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
        self.p.stdin.close()
        self.p.stdout.close()
