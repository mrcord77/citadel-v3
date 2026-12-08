"""Serial controller for disposable, network-disabled provider VM tests only."""

from contextlib import ExitStack
import base64
import io
import tarfile
import json
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import time
import tty

from release_lease import update
from dual_custody import provider, check


def main():
    tty.setraw(0)
    store = Path("/tmp/providers")
    store.mkdir(mode=0o755)
    root = Path("/dev/shm")
    network = "citadel_link_test=1" in Path("/proc/cmdline").read_text().split()
    selected = [word.split("=", 1)[1] for word in Path("/proc/cmdline").read_text().split()
                if word.startswith("citadel_provider_role=")]
    if selected and selected not in (["x"], ["h"]):
        raise ValueError("invalid provider selection")
    restoration = Path("/provider-restore.json")
    if restoration.exists():
        # This image contains only a fixture-generated archive from its earlier guest.
        for packed in json.loads(restoration.read_text()).values():
            with tarfile.open(fileobj=io.BytesIO(base64.b64decode(packed))) as archive:
                archive.extractall("/", filter="fully_trusted")
    with ExitStack() as stack:
        eps = {}
        for name, algo, uid in (("x", "xwing", 49051), ("h", "hqc-1-v5.1", 49054)):
            if selected and name != selected[0]:
                continue
            eps[name] = stack.enter_context(
                provider(
                    store / name,
                    root / name,
                    algo,
                    uid,
                    "/bin/service",
                    release=True,
                    existing=(store / name / "provider-version").exists(),
                    client_uid=(
                        (49401 if name == "x" else 49402)
                        if network
                        else check.APPLICATION
                    ),
                )
            )
        print(
            "READY " + Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            flush=True,
        )
        for line in sys.stdin:
            try:
                op, name, *args = json.loads(line)
                sock, version, restore = eps[name]
                if op == "snapshot":
                    buffer = io.BytesIO()
                    with tarfile.open(fileobj=buffer, mode="w") as archive:
                        for folder in (store / name, root / name):
                            archive.add(folder, arcname=str(folder).lstrip("/"),
                                        filter=lambda entry: None if entry.name.endswith("/socket") else entry)
                    result = base64.b64encode(buffer.getvalue()).decode()
                elif op == "service-sha256":
                    result = hashlib.sha256(Path("/bin/service").read_bytes()).hexdigest()
                elif op == "version":
                    result = version
                elif op == "clock":
                    result = time.time()
                elif op == "identity":
                    result = (root / name / "witness-id").read_text()
                elif op == "restore":
                    restore(*args)
                    result = True
                elif op == "publish":
                    kind, digest, value = args
                    folder = root / name / version
                    if kind == "pins":
                        path = folder / "release-keys.json"
                    else:
                        assert kind == "lease" and re.fullmatch("[0-9a-f]{64}", digest)
                        update(root / name, version, digest, value)
                    if kind == "pins":
                        temp = path.with_suffix(".new")
                        temp.write_text(json.dumps(value))
                        temp.replace(path)
                    result = True
                elif network and op == "csr":
                    from link_fixture import csr

                    result = csr(
                        store / (name + "-tls"),
                        name + ".provider",
                        49401 if name == "x" else 49402,
                    )
                elif network and op == "listen":
                    from link_fixture import start_server

                    index = 0 if name == "x" else 1
                    result = start_server(
                        stack,
                        "/bin/service",
                        store / (name + "-tls"),
                        49401 + index,
                        sock,
                        ("0.0.0.0", 15443 + index),
                        *args,
                    )
                elif not network and op == "use":
                    api, body = args
                    assert api in ("public-key", "decapsulate")
                    cmd = check.as_uid(
                        check.APPLICATION,
                        "curl",
                        "-sS",
                        "--max-time",
                        "4",
                        "--unix-socket",
                        str(sock),
                        "-w",
                        "%{http_code}",
                    )
                    if api == "decapsulate":
                        cmd += ["--data-binary", "@-"]
                    raw = subprocess.check_output(
                        cmd + [f"http://localhost/v1/kem/{version}/{api}"],
                        input=bytes.fromhex(body),
                    )
                    result = [int(raw[-3:]), raw[:-3].hex()]
                else:
                    raise ValueError("unsupported fixture command")
                print("RESULT " + json.dumps(result), flush=True)
            except Exception as e:
                print("ERROR " + str(e), flush=True)


if __name__ == "__main__":
    main()
