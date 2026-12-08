"""Three-boot guarded authority exercise on disposable provider and witness disks."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import time
from tenant_kem_records import provider, serve_provider, APP

service, client, phase = sys.argv[1:]
store = Path("/store")
witness = Path("/witness")


def call(sock, version, op, body=None, status=200):
    args = [
        "/usr/bin/curl",
        "--silent",
        "--show-error",
        "--max-time",
        "8",
        "--unix-socket",
        str(sock),
        "-w",
        "%{http_code}",
    ]
    if body is not None:
        args += ["--data-binary", "@-"]
    raw = subprocess.check_output(
        [*args, f"http://localhost/v1/kem/{version}/{op}"],
        input=body,
        user=APP,
        group=APP,
        extra_groups=[],
    )
    assert int(raw[-3:]) == status, (op, raw[-3:])
    return raw[:-3]


if phase == "prepare":
    subprocess.run([service, "init-witness", witness], check=True)
    for label, uid in (("A", 49051), ("B", 49053)):
        directory = store / label
        with provider(service, directory, uid, witness) as b:
            (directory / "version").write_text(b["version"])
            demo = directory / "demo"
            demo.mkdir(mode=0o700)
            (demo / "public").write_bytes(call(b["socket"], b["version"], "public-key"))
            subprocess.run([client, "xwing", demo], check=True)
            ss = call(
                b["socket"],
                b["version"],
                "decapsulate",
                (demo / "ciphertext").read_bytes(),
            )
            assert ss == (demo / "sender-secret").read_bytes()
    os.sync()
elif phase == "disable":
    v = (store / "A/version").read_text()
    subprocess.run([service, "disable-guarded", store / "A", v, witness], check=True)
    print("WITNESS_DISABLE_ACK", flush=True)
    time.sleep(120)
elif phase == "restore":
    for label, uid in (("A", 49051), ("B", 49053)):
        directory = store / label
        version = (directory / "version").read_text()
        demo = directory / "demo"
        assert (directory / version / "active").is_file()  # stale local disk for both
        with serve_provider(service, directory, uid, witness) as sock:
            raw = call(
                sock,
                version,
                "decapsulate",
                (demo / "ciphertext").read_bytes(),
                403 if label == "A" else 200,
            )
            if label == "B":
                (demo / "recipient-secret").write_bytes(raw)
                subprocess.run([client, "open", demo], check=True)
    print(
        "PASS acknowledged disable survived hard VM cut and provider-disk rollback; A denied, B exact original secret and message",
        flush=True,
    )
else:
    raise ValueError(phase)
