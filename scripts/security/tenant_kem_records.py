"""Exercise two domains through the shipping API and separate X-Wing service UIDs on disposable Linux."""

import contextlib
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

from replica_revocation import request, server

APP = 49052


@contextlib.contextmanager
def provider(binary, root, uid, witness=None):
    root.mkdir(mode=0o755)
    seed = root / "seed"
    with os.fdopen(
        os.open(seed, os.O_EXCL | os.O_CREAT | os.O_WRONLY, 0o400), "wb"
    ) as out:
        subprocess.run(
            [
                binary,
                "generate-guarded" if witness else "generate",
                "xwing",
                *([witness] if witness else []),
            ],
            stdout=out,
            check=True,
        )
    os.chown(seed, uid, uid)
    version = subprocess.check_output(
        [
            binary,
            "enroll-guarded" if witness else "enroll",
            "xwing",
            seed,
            root,
            *([witness] if witness else []),
        ],
        text=True,
    ).strip()
    assert (
        subprocess.run(
            ["test", "-r", seed], user=APP, group=APP, extra_groups=[]
        ).returncode
        != 0
    )
    with serve_provider(binary, root, uid, witness) as sock:
        yield dict(version=version, socket=sock)


@contextlib.contextmanager
def serve_provider(binary, root, uid, witness=None):
    seed = root / "seed"
    path = root / "socket"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(path))
        os.chown(path, APP, APP)
        path.chmod(0o600)
        sock.listen()
        launch = (
            "import os,sys; os.dup2(int(sys.argv[1]),3); os.set_inheritable(3,True); "
            "os.execv(sys.argv[2],sys.argv[2:])"
        )
        with subprocess.Popen(
            [
                sys.executable,
                "-c",
                launch,
                str(sock.fileno()),
                binary,
                "serve-guarded" if witness else "serve",
                "xwing",
                seed,
                root,
                str(APP),
                *([witness] if witness else []),
            ],
            pass_fds=(sock.fileno(),),
            user=uid,
            group=uid,
            extra_groups=[],
        ) as child:
            try:
                yield str(path)
            finally:
                child.terminate()
    path.unlink()


def run(api, kem, root, witness=None):
    assert os.geteuid() == 0, "use disposable Linux with permission to switch UIDs"
    root.chmod(0o711)
    # Copy into a traversable directory independently of the caller's home/target permissions.
    api = shutil.copy(api, root / "api")
    kem = shutil.copy(kem, root / "kem")
    wrapper = root / "start-api"
    audit = root / "operator-audit.jsonl"
    # The operator opens the append destination before dropping the API process privileges.
    redirect = " >>" + shlex.quote(str(audit)) if witness else ""
    wrapper.write_text(
        f"#!/bin/sh\nexec /usr/bin/setpriv --reuid={APP} --regid={APP} --clear-groups {shlex.quote(str(api))}{redirect}\n"
    )
    wrapper.chmod(0o755)
    data = root / "data"
    data.mkdir(mode=0o700)
    os.chown(data, APP, APP)
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(
        CITADEL_LOG_FORMAT="json",
        CITADEL_MASTER_KEY=master.hex(),
        CITADEL_ENV="production",
        CITADEL_REPLAY_STORE="file",
        CITADEL_RATE_LIMIT_BURST="2000",
        CITADEL_RATE_LIMIT_RPS=os.getenv("CITADEL_QUAL_RATE_RPS", "20"),
        CITADEL_API_KEY_HASH=hmac.new(
            master, admin.encode(), hashlib.sha256
        ).hexdigest(),
    )

    def post(path, body, token=admin, expected=200):
        status, result = request(port, "POST", path, token, body)
        assert status == expected, (
            path,
            status,
            expected,
            result if status != 200 else "unexpected success",
        )
        return result

    def key(kind, parent=None, suite=None):
        spec = dict(name=kind, key_type=kind)
        if parent:
            spec["parent_id"] = parent
        if suite:
            spec["record_suite"] = suite
        kid = post("/api/keys", spec, expected=201)["key_id"]
        post(f"/api/keys/{kid}/activate", {})
        return kid

    def write(kid, v=2):
        return f"/api/v{v}/keys/{kid}/records/invoice/encrypt"

    def read(v=2):
        return f"/api/v{v}/records/invoice/decrypt"

    data_fields = dict(aad="customer", context="billing")
    message = "invoice\x00\u2603"
    record = dict(plaintext=message, **data_fields)
    with server(wrapper, data, env) as port:
        root_key = key("Root")
        domains, keys, readers, writers, originals = [], [], [], [], []
        for suite in ("x25519-mlkem768", "p384-mlkem1024"):
            domain = key("Domain", root_key)
            kid = key("DataEncrypting", key("KeyEncrypting", domain), suite)
            domains.append(domain)
            keys.append(kid)
            for tokens, scope in [(readers, "record-read"), (writers, "record-write")]:
                tokens.append(
                    post(
                        "/api/auth/keys",
                        dict(name=scope, scopes=[scope], allowed_domains=[domain]),
                        expected=201,
                    )["api_key"]
                )
            originals.append(post(write(kid, 1), record, writers[-1]))
        post(write(keys[0]), record, writers[0], 404)
        if witness:
            destination = key("DataEncrypting", key("KeyEncrypting", domains[0]))

    if witness:
        witness.chmod(0o755)
        subprocess.run([kem, "init-witness", witness], check=True)
    with contextlib.ExitStack() as group:
        a = group.enter_context(provider(kem, root / "A", 49051, witness))
        b = group.enter_context(provider(kem, root / "B", 49053, witness))
        rows = [dict(p, key_id=k, domain=d) for p, k, d in zip((a, b), keys, domains)]
        if witness:
            c = group.enter_context(provider(kem, root / "C", 49054, witness))
            rows.append(dict(c, key_id=destination, domain=domains[0]))
        manifest = root / "bindings.json"
        manifest.write_text(json.dumps(rows))
        manifest.chmod(0o644)
        env["CITADEL_KEM_BINDINGS"] = str(manifest)

        def reject_config(bad_rows, mode=0o644):
            manifest.write_text(json.dumps(bad_rows))
            manifest.chmod(mode)
            result = subprocess.run(
                [wrapper],
                env=dict(env, CITADEL_DATA_DIR=str(data)),
                capture_output=True,
                timeout=10,
            )
            assert (
                result.returncode != 0
                and b"invalid CITADEL_KEM_BINDINGS" in result.stderr
            )

        reject_config([rows[0], dict(rows[1], version=a["version"])])
        reject_config(rows, 0o666)
        manifest.write_text(json.dumps([dict(rows[0], domain=domains[1]), rows[1]]))
        manifest.chmod(0o644)
        with server(wrapper, data, env) as port:
            post(write(keys[0]), record, writers[0], 403)
        manifest.write_text(json.dumps([dict(rows[0], socket=b["socket"]), rows[1]]))
        with server(wrapper, data, env) as port:
            post(write(keys[0]), record, writers[0], 503)
        manifest.write_text(json.dumps(rows))
        with server(wrapper, data, env) as port:
            blobs = [post(write(k), record, w) for k, w in zip(keys, writers)]
            for i in range(2):
                p = dict(blob=blobs[i], **data_fields)
                assert post(read(), p, readers[i]) == {"plaintext": message}
                post(read(), p, readers[1 - i], 400)
                post(write(keys[i]), record, writers[1 - i], 403)
                post(write(keys[i]), record, readers[i], 403)
                post(read(), p, writers[i], 403)
                post(f"/api/keys/{keys[i]}/rotate", {}, readers[i], 403)
                post(read().replace("invoice", "other"), p, readers[i], 400)
                post(read(), dict(p, aad="different"), readers[i], 400)
                post(read(), dict(p, context="other"), readers[i], 400)
                post(
                    read(),
                    dict(
                        p,
                        blob=dict(
                            blobs[i], provider_version=blobs[1 - i]["provider_version"]
                        ),
                    ),
                    readers[i],
                    400,
                )
                # Axum JSON extraction returns plain text for a forbidden unknown field.
                bad = urllib.request.Request(
                    f"http://127.0.0.1:{port}" + write(keys[i]),
                    data=json.dumps(dict(record, socket=b["socket"])).encode(),
                    headers={
                        "Authorization": "Bearer " + writers[i],
                        "Content-Type": "application/json",
                    },
                )
                try:
                    urllib.request.urlopen(bad, timeout=5).close()
                except urllib.error.HTTPError as e:
                    assert e.code == 422
                else:
                    raise AssertionError("accepted caller-selected provider")
                swapped = copy.deepcopy(blobs[i])
                swapped["protected_key"]["key_id"] = keys[1 - i]
                post(read(), dict(p, blob=swapped), readers[i], 400)
                post(
                    read(),
                    dict(
                        p, blob=dict(blobs[i], payload_hex=blobs[1 - i]["payload_hex"])
                    ),
                    readers[i],
                    400,
                )
                post(read(1), dict(p, blob=blobs[i]["protected_key"]), readers[i], 400)
                assert post(read(1), dict(p, blob=originals[i]), readers[i]) == {
                    "plaintext": message
                }
            post(f"/api/keys/{keys[0]}/rotate", {})
            assert post(read(), dict(blob=blobs[0], **data_fields), readers[0]) == {
                "plaintext": message
            }
        with server(wrapper, data, env) as port:
            for i in range(2):
                assert post(read(), dict(blob=blobs[i], **data_fields), readers[i]) == {
                    "plaintext": message
                }
            if witness:
                from tenant_qualification import qualify

                shutil.copytree(root / "A" / a["version"], root / "stale")
                qualify(
                    root,
                    witness,
                    kem,
                    port,
                    post,
                    rows,
                    readers,
                    writers,
                    originals,
                    admin,
                )
                assert (
                    subprocess.run(
                        [kem, "disable", root / "A", a["version"]]
                    ).returncode
                    != 0
                )
                subprocess.run(
                    [kem, "disable-guarded", root / "A", a["version"], witness],
                    check=True,
                )
            else:
                subprocess.run([kem, "disable", root / "A", a["version"]], check=True)
            post(read(), dict(blob=blobs[0], **data_fields), readers[0], 503)
            post(write(keys[0]), record, writers[0], 503)
            assert post(read(), dict(blob=blobs[1], **data_fields), readers[1]) == {
                "plaintext": message
            }
            if witness:
                # Keep B active as the positive control during a cold restore.
                cold = (blobs, rows, env, wrapper, data, readers, data_fields, message)
            else:
                post(f"/api/keys/{keys[1]}/revoke", {"reason": "qualification"})
                status, body = request(
                    port, "POST", read(), readers[1], dict(blob=blobs[1], **data_fields)
                )
                assert status in (400, 403) and "plaintext" not in body
    if witness:
        from tenant_qualification import restore

        restore(root, witness, kem, serve_provider, cold)
    if witness:
        events = [json.loads(line) for line in audit.read_text().splitlines()]
        records = [
            e["fields"]
            for e in events
            if e.get("target") == "citadel_api::record_audit"
        ]
        for op in ("read", "write", "migrate-source", "migrate-destination"):
            assert any(
                e.get("operation") == op
                and e.get("status") == 200
                and e.get("credential_id")
                and e.get("provider_version")
                and e.get("domain")
                for e in records
            )
        assert any(
            e.get("operation") == "read"
            and e.get("status") == 503
            and e.get("provider_version") == rows[0]["version"]
            for e in records
        )
        lines = json.dumps(records)
        assert all(token not in lines for token in [admin, *readers, *writers])
        assert "plaintext" not in lines
        if os.environ.get("CITADEL_QUAL_AUDIT"):
            Path(os.environ["CITADEL_QUAL_AUDIT"]).write_text(
                json.dumps(records, indent=2)
            )
        print(
            "PASS operator-collected credential, domain, version, operation and result audit events"
        )
    print(
        "PASS exact records for two domains; distinct UIDs; cross-tenant and scope denial; binding tamper "
        "denied; legacy A3/A4 readable; API restart; key rotation; provider disable; Citadel revocation"
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        args = [str(Path(p).resolve()) for p in sys.argv[1:3]]
        if sys.argv[3:] == ["--guarded"]:
            with tempfile.TemporaryDirectory(dir="/dev/shm") as external:
                run(*args, Path(tmp), Path(external))
        elif not sys.argv[3:]:
            run(*args, Path(tmp))
        else:
            raise SystemExit("expected API PROVIDER [--guarded]")
