"""Back up disposable invoice state, stop every service, and boot restored providers."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from link_trial import NetworkTrial
from release_guest import Guest


def restore_services(trial, resources, base, manifest, endpoints, data, database,
                     root_file, credential_store, signers, service, events, disabled_roles=()):
    """Return new endpoints after stopping all providers and recreating their kernels."""
    started = time.monotonic()
    fleet = trial.guest
    if not hasattr(fleet, "baseline_image"):
        fleet.baseline_image = fleet.guests["x"].image
    before = {role: guest.boot_id for role, guest in fleet.guests.items()}
    with tempfile.TemporaryDirectory() as directory:
        backup = Path(directory)
        packed = {role: fleet.call("snapshot", role) for role in ("x", "h")}
        sources = [Path(data), Path(database), Path(root_file), Path(credential_store)]
        sources.extend(Path(signer.seed) for signer in signers)
        for index, source in enumerate(sources):
            subprocess.run(["cp", "-a", source, backup / str(index)], check=True)
        for role, value in packed.items():
            events("cold provider backup retained", role=role,
                   sha256=hashlib.sha256(value.encode()).hexdigest())
        resources.close()
        for guest in fleet.guests.values():
            guest.__exit__()
        assert all(guest.p.poll() is not None for guest in fleet.guests.values())
        events("all invoice API and provider services stopped", provider_boot_ids=before,
               api_already_stopped=True, tls_relays_stopped=True)
        # Restore onto empty paths. Keep ownership and modes from the backup.
        for index, source in enumerate(sources):
            if source.is_dir():
                shutil.rmtree(source)
            else:
                source.unlink()
            subprocess.run(["cp", "-a", backup / str(index), source], check=True)
        for role in ("x", "h"):
            overlay = backup / role
            overlay.mkdir()
            (overlay / "provider-restore.json").write_text(json.dumps({role: packed[role]}))
            cpio = subprocess.check_output(
                [os.environ["BUSYBOX"], "cpio", "-o", "-H", "newc"],
                cwd=overlay, input=b"./provider-restore.json\n", stderr=subprocess.DEVNULL)
            image = backup / (role + ".gz")
            image.write_bytes(Path(fleet.baseline_image).read_bytes() + gzip.compress(cpio))
            replacement = Guest(str(image), fleet.network_ports, role)
            replacement.__enter__()
            fleet.guests[role] = replacement
        after = {role: guest.boot_id for role, guest in fleet.guests.items()}
        assert all(after[role] != before[role] for role in before)
        newbase = base / ("cold-links-" + str(time.monotonic_ns()))
        newbase.mkdir(mode=0o711)
        links = NetworkTrial(signers, newbase, fleet)
        links.disabled_roles = disabled_roles
        new_endpoints = [
            resources.enter_context(links.linked_provider(newbase / role, newbase / ("w-" + role),
                                                          algo, uid, service))
            for role, algo, uid in (("x", "xwing", 49051), ("h", "hqc-1-v5.1", 49054))]
        bindings = json.loads(manifest.read_text())
        bindings[0].update(version=new_endpoints[0][1], socket=str(new_endpoints[0][0]),
                           hqc=dict(version=new_endpoints[1][1], socket=str(new_endpoints[1][0])))
        manifest.write_text(json.dumps(bindings))
        events("cold restoration started clean provider kernels", before=before, after=after,
               provider_versions_preserved=[new_endpoints[i][1] == endpoints[i][1] for i in range(2)],
               elapsed_seconds=time.monotonic() - started)
        assert all(new_endpoints[i][1] == endpoints[i][1] for i in range(2))
    return new_endpoints
