"""Rehearse a fenced TLS certificate rotation against disposable real providers."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile

from dual_custody import check, provider
from link_fixture import csr, fingerprint, listener, running, start_server
from link_trial import NetworkTrial


def trial(service, base, witness, algorithm, expected_size, sender):
    ingress, egress = 49401, 49411
    authority = NetworkTrial([], base, None)
    with provider(base / "provider", witness / "current", algorithm, 49051,
                  service, False, ingress) as (backend, version, _):
        def enroll(generation):
            server, client = [base / f"{generation}-{role}" for role in ("server", "client")]
            cert = authority.issue(server, csr(server, "provider.test", ingress),
                                   "provider.test", "serverAuth")
            peer = authority.issue(client, csr(client, "api", egress), "api", "clientAuth")
            return server, client, cert, peer

        def read(scope, endpoint, port, client, pin, expect_ok):
            path = base / endpoint
            sock = scope.enter_context(listener(socket.AF_UNIX, str(path)))
            scope.enter_context(running(service, egress, sock, [
                "link-client", f"127.0.0.1:{port}", authority.ca, client / "cert",
                client / "key", pin, "provider.test", str(check.APPLICATION)]))
            result = subprocess.run(check.as_uid(check.APPLICATION, "curl", "-fsS",
                "--max-time", "5", "--unix-socket", str(path),
                f"http://localhost/v1/kem/{version}/public-key"), capture_output=True)
            if expect_ok:
                assert result.returncode == 0 and len(result.stdout) == expected_size
            else:
                assert result.returncode != 0 and not result.stdout
            return result.stdout

        message_dir = base / "message"
        message_dir.mkdir(mode=0o700)

        def open_original(endpoint):
            shared = check.request(base / endpoint, version, "decapsulate",
                                   (message_dir / "ciphertext").read_bytes())
            (message_dir / "recipient-secret").write_bytes(shared)
            subprocess.run([sender, "open", message_dir], check=True)

        old, new = enroll("old"), enroll("next")
        assert fingerprint(old[2]) != fingerprint(new[2])
        assert fingerprint(old[3]) != fingerprint(new[3])
        with ExitStack() as endpoints:
            port = start_server(endpoints, service, old[0], ingress, backend,
                                ("127.0.0.1", 0), old[2], authority.ca.read_text(), fingerprint(old[3]))
            original = read(endpoints, "initial", port, old[1], fingerprint(old[2]), True)
            (message_dir / "public").write_bytes(original)
            subprocess.run([sender, algorithm, message_dir], check=True)
            open_original("initial")
        with ExitStack() as outage:
            read(outage, "fenced", port, old[1], fingerprint(old[2]), False)
        with ExitStack() as endpoints:
            port = start_server(endpoints, service, new[0], ingress, backend,
                                ("127.0.0.1", 0), new[2], authority.ca.read_text(), fingerprint(new[3]))
            read(endpoints, "stale-client", port, old[1], fingerprint(new[2]), False)
            read(endpoints, "stale-pin", port, new[1], fingerprint(old[2]), False)
            assert read(endpoints, "current", port, new[1], fingerprint(new[2]), True) == original
            open_original("current")
        print(f"PASS {algorithm}: original key, outage denial, retired client denial, retired pin denial, same encrypted message opened exactly before and after rollover")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", type=Path)
    parser.add_argument("xwing_sender", type=Path)
    parser.add_argument("hqc_sender", type=Path)
    args = parser.parse_args()
    service = str(args.service.resolve(strict=True))
    if os.getuid() != 0 or not __debug__:
        raise SystemExit("Run as root in a disposable Linux fixture with Python assertions enabled")
    for algorithm, size, sender in (("xwing", 1216, args.xwing_sender),
                                    ("hqc-1-v5.1", 2241, args.hqc_sender)):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory(dir="/dev/shm") as retained:
            base, witness = Path(temp), Path(retained)
            base.chmod(0o711)
            witness.chmod(0o711)
            executable = shutil.copy(service, base / "provider-service")
            trial(executable, base, witness, algorithm, size, sender.resolve(strict=True))


if __name__ == "__main__":
    main()
