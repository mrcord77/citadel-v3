"""Run the synthetic accounts-payable workflow against two single-provider VMs."""
import argparse
from contextlib import ExitStack, contextmanager
import json
import hashlib
import os
from pathlib import Path
import shutil
import signal
import socket
import tempfile
import time

from external_approval import LocalSigner
from link_fixture import listener
from link_trial import NetworkTrial
from release_guest import Guest


class ProviderFleet:
    def __init__(self, stack, image, events):
        self.events = events
        roles = ("x", "h")
        with ExitStack() as reservations:
            sockets = [reservations.enter_context(listener(socket.AF_INET, ("127.0.0.1", 0)))
                       for _ in roles]
            self.network_ports = [sock.getsockname()[1] for sock in sockets]
        self.guests = {role: stack.enter_context(Guest(image, self.network_ports, role))
                       for role in roles}
        boots = {role: guest.boot_id for role, guest in self.guests.items()}
        boots["application"] = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if len(set(boots.values())) != 3:
            raise RuntimeError("expected three distinct boot IDs")
        events("topology", boot_ids=boots)

    def call(self, operation, name, *args):
        return self.guests[name].call(operation, name, *args)

    @contextmanager
    def outage(self, name):
        proc = self.guests[name].p
        proc.send_signal(signal.SIGSTOP)
        try:
            deadline = time.monotonic() + 5
            while not any(line.startswith("State:") and "(stopped)" in line
                          for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines()):
                if time.monotonic() >= deadline:
                    raise RuntimeError("provider VM did not suspend")
                time.sleep(.01)
            self.events("vm_suspended", role=name)
            yield
        finally:
            proc.send_signal(signal.SIGCONT)
            self.events("vm_resumed", role=name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("api", "service", "signer", "image", "evidence"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--cold-restore", action="store_true")
    parser.add_argument("--boot-check", action="store_true")
    args = parser.parse_args()
    if os.getuid() != 0 or not __debug__:
        raise RuntimeError("requires root inside disposable Linux environment and active asserts")
    os.umask(0o022)
    with ExitStack() as stack:
        out = stack.enter_context(args.evidence.open("x"))
        def events(event, **fields):
            print(json.dumps(dict(event=event, monotonic=time.monotonic(), **fields)), file=out, flush=True)
        guests = ProviderFleet(stack, args.image, events)
        expected = hashlib.sha256(args.service.read_bytes()).hexdigest()
        measured = {role: guests.call("service-sha256", role) for role in guests.guests}
        if any(value != expected for value in measured.values()):
            raise RuntimeError("provider guest image does not contain the selected service")
        events("provider executable verified in both guests", expected_sha256=expected, actual_sha256=measured)
        stack.callback(lambda: [g.__exit__() for g in guests.guests.values()])
        if args.boot_check:
            for role in guests.guests:
                events("reachable", role=role, version=guests.call("version", role))
            return
        from invoice_scenario import run_invoice
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        base.chmod(0o711)
        binary = shutil.copy(args.signer, base / "custodian")
        signers = [LocalSigner(binary, base / f"custodian-{i}", 49201 + i) for i in range(2)]
        trial = NetworkTrial(signers, base, guests)
        trial.cold_restore = args.cold_restore
        service = shutil.copy(args.service, base / "provider-service")
        run_invoice(base, str(args.api), service, signers, trial, events)
        events("completed")

if __name__ == "__main__":
    main()
