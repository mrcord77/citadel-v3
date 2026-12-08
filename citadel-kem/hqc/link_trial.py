"""End-to-end TLS, release leases and durable staged record migration."""

import argparse
from contextlib import closing, contextmanager, ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from dual_custody import check, provider
from external_approval import LocalSigner
from link_fixture import csr, fingerprint, listener, openssl, running, start_server
from native_api import run
from release_trial import Trial
from release_lease import update
from staged_record_migration import stage


class NetworkTrial(Trial):
    def __init__(self, signers, base, guest):
        super().__init__(signers)
        self.guest = guest
        self.provider = self.linked_provider
        self.base = base
        self.ca = base / "ca.pem"
        self.ca_key = base / "ca.key"
        openssl(
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            "/CN=Citadel disposable CA",
            "-days",
            "2",
            "-keyout",
            self.ca_key,
            "-out",
            self.ca,
        )

    def issue(self, folder, request, identity, usage):
        folder.mkdir(exist_ok=True)
        (folder / "csr").write_text(request)
        (folder / "extensions").write_text(
            f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\nsubjectAltName=DNS:{identity}\n"
        )
        openssl(
            "x509",
            "-req",
            "-in",
            folder / "csr",
            "-CA",
            self.ca,
            "-CAkey",
            self.ca_key,
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            folder / "extensions",
            "-out",
            folder / "cert",
        )
        return (folder / "cert").read_text()

    @contextmanager
    def linked_provider(self, base, witness, algo, uid, service):
        name = base.name
        index = ("x", "h").index(name)
        ingress = 49401 + index
        egress = 49411 + index
        pki = self.base / (name + "-pki")
        pki.mkdir(mode=0o755)
        srv = pki / "server"
        cli = pki / "client"
        with ExitStack() as stack:
            hostname = name + ".provider"
            if self.guest:
                version = self.guest.call("version", name)
                request = self.guest.call("csr", name)
                def restore(disabled=False):
                    return self.guest.call("restore", name, disabled)
            else:
                sock, version, restore = stack.enter_context(
                    provider(base, witness, algo, uid, service, True, ingress)
                )
                request = csr(srv, hostname, ingress)
            server_cert = self.issue(srv, request, hostname, "serverAuth")
            if index == 0:
                # The guest clock check below must also cover the alternate client.
                # An as-yet-invalid alternate would confound the wrong-pin control.
                alternate = pki / "other"
                self.issue(
                    alternate, csr(alternate, "other", egress), "other", "clientAuth"
                )
            client_cert = self.issue(
                cli, csr(cli, "api-" + name, egress), "api-" + name, "clientAuth"
            )
            server_args = (server_cert, self.ca.read_text(), fingerprint(client_cert))
            if self.guest:
                start = (
                    subprocess.check_output(
                        [
                            "openssl",
                            "x509",
                            "-in",
                            cli / "cert",
                            "-noout",
                            "-startdate",
                        ],
                        text=True,
                    )
                    .strip()
                    .split("=", 1)[1]
                )
                valid_from = (
                    datetime.strptime(start, "%b %d %H:%M:%S %Y GMT")
                    .replace(tzinfo=timezone.utc)
                    .timestamp()
                )
                limit = time.monotonic() + 15
                while self.guest.call("clock", name) < valid_from:
                    if time.monotonic() >= limit:
                        raise RuntimeError(
                            "guest clock did not reach issued certificate validity"
                        )
                    time.sleep(0.2)
                self.guest.call("listen", name, *server_args)
                port = self.guest.network_ports[index]
            else:
                port = start_server(
                    stack, service, srv, ingress, sock, ("127.0.0.1", 0), *server_args
                )
            address = f"127.0.0.1:{port}"

            def launch(
                scope, path, certdir, pin, server_name, local_uid=check.APPLICATION
            ):
                sock = scope.enter_context(listener(socket.AF_UNIX, str(path)))
                scope.enter_context(
                    running(
                        service,
                        egress,
                        sock,
                        [
                            "link-client",
                            address,
                            self.ca,
                            certdir / "cert",
                            certdir / "key",
                            pin,
                            server_name,
                            str(local_uid),
                        ],
                    )
                )

            out = pki / "api.sock"
            launch(stack, out, cli, fingerprint(server_cert), hostname)
            disabled = name in getattr(self, "disabled_roles", ())
            pk = check.request(out, version, "public-key", status=403 if disabled else 200)
            if not disabled:
                assert len(pk) == (1216 if index == 0 else 2241)
            if index == 0:
                for case, certdir, pin, dns, local_uid in [
                    ("wrong-server-pin", cli, "0" * 64, hostname, check.APPLICATION),
                    (
                        "wrong-client-pin",
                        alternate,
                        fingerprint(server_cert),
                        hostname,
                        check.APPLICATION,
                    ),
                    (
                        "wrong-hostname",
                        cli,
                        fingerprint(server_cert),
                        "other.invalid",
                        check.APPLICATION,
                    ),
                    ("wrong-local-UID", cli, fingerprint(server_cert), hostname, 99999),
                ]:
                    with ExitStack() as trial:
                        bad = pki / case
                        launch(trial, bad, certdir, pin, dns, local_uid)
                        rejected = subprocess.run(
                            check.as_uid(
                                check.APPLICATION,
                                "curl",
                                "-sS",
                                "--max-time",
                                "5",
                                "--unix-socket",
                                str(bad),
                                f"http://localhost/v1/kem/{version}/public-key",
                            ),
                            capture_output=True,
                        )
                        assert rejected.returncode and not rejected.stdout, case
                        print(json.dumps(dict(control=case, denied=True)), flush=True)
            print(
                json.dumps(
                    dict(
                        provider_link=name,
                        exact_public_key=not disabled,
                        disabled_version_denied=disabled,
                        peer=fingerprint(server_cert),
                    )
                ),
                flush=True,
            )
            yield out, version, restore

    def staged(
        self,
        base,
        witnesses,
        endpoints,
        port,
        source,
        destination,
        fields,
        both,
        reader,
        writer,
    ):
        rec = "migration-test"

        def http(route, body, token=both):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}" + route,
                headers={
                    "Authorization": "Bearer " + token,
                    "Content-Type": "application/json",
                },
                data=json.dumps(body).encode(),
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.load(r), r.headers

        def call(op, payload):
            return http(f"/api/v2/records/{rec}/{op}", payload)

        def encrypt(message):
            # Write credential includes encrypt; the migration credential requires only record scopes.
            return http(
                f"/api/v2/keys/{source}/records/{rec}/encrypt",
                dict(fields, plaintext=message),
                writer,
            )[1]

        def refused(fn, expected):
            try:
                fn()
            except urllib.error.HTTPError as e:
                assert e.code == expected, (expected, e.code)
                e.close()
            else:
                raise AssertionError("unexpected success")

        old = encrypt("first version")
        newer = encrypt("concurrently edited \u2603")
        path = base / "app.sqlite"
        with closing(sqlite3.connect(path)) as db:
            db.execute(
                "CREATE TABLE records(id TEXT PRIMARY KEY, revision INTEGER, blob TEXT, aad TEXT, context TEXT)"
            )
            with db:
                db.execute(
                    "INSERT INTO records VALUES(?,1,?,?,?)",
                    (rec, json.dumps(old), fields["aad"], fields["context"]),
                )
            first = stage(db, rec, destination, call)
            assert first == stage(db, rec, destination, call)
            refused(lambda: stage(db, rec, destination, call, finish=True), 503)
            refused(
                lambda: http(
                    f"/api/v2/records/{rec}/migrate/prepare",
                    dict(fields, blob=old, destination_key_id=destination),
                    reader,
                ),
                403,
            )
            assert (
                json.loads(db.execute("SELECT blob FROM records").fetchone()[0]) == old
            )
            with db:
                db.execute("UPDATE records SET blob=?,revision=2", (json.dumps(newer),))
        with closing(sqlite3.connect(path)) as db:
            try:
                stage(db, rec, destination, call, finish=True)
            except ValueError as e:
                assert "current revision" in str(e)
            else:
                raise AssertionError("stale stage committed")
            pending = stage(db, rec, destination, call)
            assert pending["targets"] != first["targets"]
            candidate = json.loads(
                db.execute("SELECT candidate FROM citadel_migration_stage").fetchone()[
                    0
                ]
            )
            now = int(self.guest.call("clock", "x") if self.guest else time.time())
            for i, (kind, name) in enumerate((("xwing", "x"), ("hqc", "h"))):
                digest = pending["targets"][kind]["sha256"]
                version = endpoints[i][1]
                assert version == pending["targets"][kind]["version"]
                if self.guest:
                    wid = self.guest.call("identity", name)
                else:
                    wid = (witnesses / name / "witness-id").read_text()
                pins = dict(public_keys=[s.public for s in self.signers])
                sigs = [
                    subprocess.check_output(
                        s.command
                        + [
                            "sign-release",
                            s.seed,
                            wid,
                            version,
                            digest,
                            str(now - 3),
                            str(now + 120),
                        ],
                        text=True,
                    ).strip()
                    for s in self.signers
                ]
                lease = dict(start=now - 3, end=now + 120, signatures=sigs)
                if self.guest:
                    self.guest.call("publish", name, "pins", None, pins)
                    self.guest.call("publish", name, "lease", digest, lease)
                else:
                    (witnesses / name / version / "release-keys.json").write_text(
                        json.dumps(pins)
                    )
                    update(witnesses / name, version, digest, lease)
                if i == 0:
                    refused(lambda: stage(db, rec, destination, call, finish=True), 503)
            refused(
                lambda: call(
                    "migrate",
                    dict(
                        fields,
                        blob=old,
                        destination_key_id=destination,
                        candidate=candidate,
                    ),
                ),
                400,
            )
            # Race an application write after the server has verified both records.
            with closing(sqlite3.connect(base / "race.sqlite")) as race:
                db.backup(race)

                def edit_after_verify(operation, payload):
                    response = call(operation, payload)
                    with (
                        closing(sqlite3.connect(base / "race.sqlite")) as writer_db,
                        writer_db,
                    ):
                        writer_db.execute(
                            "UPDATE records SET blob=?,revision=revision+1 WHERE id=?",
                            (json.dumps(old), rec),
                        )
                    return response

                try:
                    stage(race, rec, destination, edit_after_verify, finish=True)
                except ValueError as e:
                    assert "concurrent change" in str(e)
                else:
                    raise AssertionError("concurrent edit overwritten")
                assert (
                    json.loads(race.execute("SELECT blob FROM records").fetchone()[0])
                    == old
                )
            with closing(sqlite3.connect(path)) as resumed:
                assert stage(resumed, rec, destination, call) == pending
            assert stage(db, rec, destination, call, finish=True) == dict(
                state="committed", revision=3
            )
            final = json.loads(db.execute("SELECT blob FROM records").fetchone()[0])
            assert call("decrypt", dict(fields, blob=final))[1] == {
                "plaintext": "concurrently edited \u2603"
            }
            assert (
                stage(db, rec, destination, call, finish=True)["state"]
                == "already verified"
            )
        # The following release rehearsal uses fresh ciphertexts with no leases.
        print(
            "PASS staged migration: unchanged live row before approval, fresh revision after edit, one-provider denial, mismatched candidate denial, exact verified read after reopen and retry",
            flush=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("api", "service", "signer"):
        parser.add_argument(arg)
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

            with ExitStack() as ports:
                reserved = [
                    ports.enter_context(listener(socket.AF_INET, ("127.0.0.1", 0)))
                    for _ in range(2)
                ]
                numbers = [s.getsockname()[1] for s in reserved]
            guest = stack.enter_context(Guest(args.guest_image, numbers))
        trial = NetworkTrial(signers, base, guest)
        run(
            base,
            witness,
            0,
            args.api,
            args.service,
            release_trial=trial,
            staged_trial=trial.staged,
        )


if __name__ == "__main__":
    main()
