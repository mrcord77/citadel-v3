"""Exercise the provider release policy on real records. Run on a disposable Linux host."""

import argparse
import hashlib
from contextlib import ExitStack
from functools import partial
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import urllib.request

from dual_custody import provider
from external_approval import LocalSigner
from release_lease import update
from native_api import check, request, run, server


def publish(path, value):
    path.parent.mkdir(mode=0o755, exist_ok=True)
    staged = path.with_suffix(".new")
    staged.write_text(json.dumps(value))
    staged.replace(path)


class Trial:
    def __init__(self, signers, guest=None):
        self.signers = signers
        self.guest = guest
        self.provider = guest.provider if guest else partial(provider, release=True)

    def __call__(
        self,
        base,
        witnesses,
        service,
        endpoints,
        port,
        write,
        body,
        writer,
        read,
        fields,
        reader,
        outsider,
        message,
        data,
        config,
        wrapper,
        primary,
    ):
        def encrypt():
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}{write}",
                headers={
                    "Authorization": f"Bearer {writer}",
                    "Content-Type": "application/json",
                },
                data=json.dumps(body).encode(),
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                targets = [
                    r.headers[f"citadel-{algo}-ciphertext-sha256"]
                    for algo in ("xwing", "hqc")
                ]
                assert all(t and len(bytes.fromhex(t)) == 32 for t in targets)
                return dict(fields, blob=json.load(r)), targets

        record, digests = encrypt()
        other, other_digests = encrypt()
        assert all(a != b for a, b in zip(digests, other_digests))

        def verify(case, expected, obj=record, token=reader):
            code, result = request(port, "POST", read, token, obj)
            assert code == expected, (case, code, expected, result)
            if expected == 200:
                assert result == {"plaintext": message}
            print(
                json.dumps(dict(case=case, status=code, exact_plaintext=code == 200)),
                flush=True,
            )

        def direct(case, expected):
            if self.guest is None or self.guest.network_ports:
                return
            for i, name in enumerate(("x", "h")):
                ct = self.guest.first_ciphertexts[name]
                assert hashlib.sha256(ct).hexdigest() == digests[i]
                sock, version, _ = endpoints[i]
                code = expected[i]
                response = check.request(sock, version, "decapsulate", ct, status=code)
                if code == 200:
                    assert len(response) == 32
                else:
                    assert response.strip() == b"denied"
                print(
                    json.dumps(dict(direct_api_uid=case, provider=name, status=code)),
                    flush=True,
                )

        def configure(i, kind, digest, value):
            name = ("x", "h")[i]
            if self.guest:
                self.guest.call("publish", name, kind, digest, value)
            else:
                root = witnesses / name / endpoints[i][1]
                if kind == "pins":
                    publish(root / "release-keys.json", value)
                else:
                    update(witnesses / name, endpoints[i][1], digest, value)

        keys = [s.public for s in self.signers]
        clock = (lambda: self.guest.call("clock", "x")) if self.guest else time.time
        now = int(clock())
        wids = []
        for i, (name, algo) in enumerate((("x", "xwing"), ("h", "hqc-1-v5.1"))):
            if self.guest:
                wid = self.guest.call("identity", name)
            else:
                wid = (witnesses / name / "witness-id").read_text()
                for mode in ("enroll", "enroll-guarded"):
                    cmd = [
                        service,
                        mode,
                        algo,
                        base / name / "seed",
                        base / name / "authority",
                    ]
                    if mode.endswith("guarded"):
                        cmd.append(witnesses / name)
                    refusal = subprocess.run(cmd, capture_output=True, text=True)
                    assert (
                        refusal.returncode
                        and "invalid algorithm-bound seed" in refusal.stderr
                    )
            wids.append(wid)

        def lease(
            i, *, signers=(0, 1), span=None, target=None, witness=None, version=None
        ):
            start, end = span or (now - 5, now + 300)
            args = [
                witness or wids[i],
                version or endpoints[i][1],
                target or digests[i],
                str(start),
                str(end),
            ]
            sigs = []
            for signer in signers:
                s = self.signers[signer]
                sigs.append(
                    subprocess.check_output(
                        s.command + ["sign-release", s.seed, *args], text=True
                    ).strip()
                )
            return dict(start=start, end=end, signatures=sigs)

        verify("missing pins and leases", 503)
        for i in range(2):
            configure(i, "pins", None, dict(public_keys=keys))
        verify("pins only", 503)
        direct("without authorization", (403, 403))
        for i in range(2):
            configure(i, "lease", digests[i], lease(i, signers=(0, 0)))
        verify("first custodian alone", 503)
        for i in range(2):
            configure(i, "lease", digests[i], lease(i, signers=(1, 1)))
        verify("second custodian alone", 503)
        grants = [lease(i) for i in range(2)]
        configure(0, "lease", digests[0], grants[0])
        verify("X-Wing alone", 503)
        configure(1, "lease", digests[1], grants[1])
        verify("both providers authorized", 200)
        direct("authorized window", (200, 200))
        if self.guest is None:
            pins = witnesses / "x" / endpoints[0][1] / "release-keys.json"
            os.chown(pins, check.APPLICATION, check.APPLICATION)
            verify("API-owned trust file", 503)
            os.chown(pins, 0, 0)
            verify("operator-owned trust restored", 200)
        configure(0, "lease", digests[0], None)
        verify("withdrawn before expiry", 503)
        configure(0, "lease", digests[0], grants[0])
        verify("republished while valid", 200)
        verify("another tenant", 400, token=outsider)
        verify("same key and plaintext, other ciphertext", 503, other)
        for i in range(2):
            configure(i, "lease", other_digests[i], grants[i])
        verify("copied signed leases", 503, other)
        for name, bad in [
            ("wrong witness", lease(0, witness=wids[1])),
            ("wrong version", lease(0, version=endpoints[1][1])),
            ("future grant", lease(0, span=(now + 1800, now + 1810))),
            ("altered expiry", dict(grants[0], end=now + 310)),
        ]:
            configure(0, "lease", digests[0], bad)
            verify(name, 503)
        configure(0, "pins", None, dict(public_keys=[keys[0], keys[0]]))
        configure(0, "lease", digests[0], lease(0, signers=(0, 0)))
        verify("duplicate trust anchors", 503)
        configure(0, "pins", None, dict(public_keys=keys))
        end = int(clock()) + 6
        configure(0, "lease", digests[0], lease(0, span=(end - 30, end)))
        verify("live short lease", 200)
        limit = time.monotonic() + 20
        while (provider_time := clock()) < end:
            if time.monotonic() > limit:
                raise RuntimeError("provider clock failed to advance to the expiry")
            time.sleep(0.25)
        print(
            json.dumps(
                dict(
                    lease_end=end,
                    provider_time=provider_time,
                    api_host_time=time.time(),
                )
            ),
            flush=True,
        )
        verify("expired without provider restart", 503)
        primary.close()
        restored = base / "release-restore"
        subprocess.run(["cp", "-a", data, restored], check=True)
        for e in endpoints:
            e[2]()
        # An ordinary API process without local approval enrollment loads a fresh
        # independently named manifest and the restored tenant credentials/master.
        changed = base / "replacement-api-bindings.json"
        changed.write_bytes(Path(config["CITADEL_KEM_BINDINGS"]).read_bytes())
        with server(
            wrapper, restored, dict(config, CITADEL_KEM_BINDINGS=str(changed))
        ) as port:
            verify("replacement API plus restored primary stores, expired lease", 503)
            direct("after restore", (403, 200))
            configure(0, "lease", digests[0], grants[0])
            verify("restored authorized record", 200)
            endpoints[0][2](disabled=True)
            verify("disabled provider with signed lease", 503)
        print(
            "PASS provider-enforced release, exact restored record and independent witness denial",
            flush=True,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api")
    parser.add_argument("service")
    parser.add_argument("signer")
    parser.add_argument("--guest-image", type=Path)
    args = parser.parse_args()
    os.umask(0o022)
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        base.chmod(0o711)
        witness = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/dev/shm")))
        binary = shutil.copy(args.signer, base / "custodian")
        signers = [
            LocalSigner(binary, base / f"custodian-{i}", 49201 + i) for i in range(2)
        ]
        guest = None
        if args.guest_image:
            from release_guest import Guest

            guest = stack.enter_context(Guest(args.guest_image))
        run(
            base,
            witness,
            0,
            args.api,
            args.service,
            release_trial=Trial(signers, guest),
        )
