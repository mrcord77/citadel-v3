"""Linux loopback rehearsal. Limit only the disposable child API's file growth."""
import contextlib
import shutil
import time
import hashlib
import json
from pathlib import Path
import resource
import secrets
import sys
import subprocess
import tempfile

from audit_read_gateway import Pool, router
from location_admission import environment
from replica_revocation import request, server_process


def rehearse(api, cli, extra, zeros=0):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        data = root / "data"
        admin = secrets.token_hex(32)
        env = environment(root, secrets.token_hex(32), admin)
        env["CITADEL_DATA_DIR"] = str(data)
        subprocess.run([cli, "backup", "init-revocations"], env=env, capture_output=True, check=True)
        # Ignore SIGXFSZ so write returns EFBIG instead of terminating the process.
        launcher = root / "launch"
        launcher.write_text("#!/usr/bin/python3\nimport os,signal\nsignal.signal(signal.SIGXFSZ,signal.SIG_IGN)\nos.execl(os.environ['TEST_API'], 'citadel-api')\n")
        launcher.chmod(0o700)
        env["TEST_API"] = str(api)
        audit = data / "citadel-audit.jsonl"
        with server_process(api, data, env) as (port, _):
            def post(path, body, status=200):
                code, value = request(port, "POST", path, admin, body)
                assert code == status, (path, code)
                return value

            parent = None
            for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
                body = dict(key_type=kind, name="recovery")
                if parent:
                    body["parent_id"] = parent
                parent = post("/api/keys", body, 201)["key_id"]
                post(f"/api/keys/{parent}/activate", {})
                if kind == "Domain":
                    tenant = parent
            retired = post("/api/auth/keys", dict(name="old", scopes=["record-read"],
                           allowed_domains=[tenant]), 201)
            reader, withdraw = [post("/api/auth/keys", dict(name=name, scopes=["record-read"],
                                allowed_domains=[tenant]), 201) for name in ("reader", "withdraw")]
            message = secrets.token_hex(64)
            blob = post(f"/api/v1/keys/{parent}/records/one/encrypt",
                        dict(plaintext=message, aad="a", context="c"))
            read = dict(blob=blob, aad="a", context="c")
            path = "/api/v1/records/one/decrypt"
            key = retired["api_key"]
            assert request(port, "POST", path, key, read)[1]["plaintext"] == message
            assert request(port, "DELETE", "/api/auth/keys/"+retired["key_id"], admin)[0] == 200
            assert request(port, "POST", path, key, read)[0] == 401
            assert post(path, read)["plaintext"] == message
        shared = root / "authority"
        shared.mkdir()
        authority = shared / "api-keys.json"
        (data / "api-keys.json").rename(authority)
        env["CITADEL_API_KEYS_PATH"] = str(authority)
        second = root / "standby"
        shutil.copytree(data, second)

        def exact(at, credential=reader["api_key"]):
            code, value = request(at, "POST", path, credential, read)
            return code == 200 and value["plaintext"] == message

        def challenge(at):
            code, value = request(at, "POST", path, key, read)
            return authority.is_file() and code == 401 and "plaintext" not in (value or {}) and exact(at)

        pool = Pool(challenge)
        with contextlib.ExitStack() as stack:
            port, child = stack.enter_context(server_process(launcher, data, env))
            standby = stack.enter_context(server_process(api, second, env))
            assert pool.enroll(port, child) and pool.enroll(*standby)
            gateway = stack.enter_context(router(pool, path))
            assert exact(gateway)
            assert exact(gateway, withdraw["api_key"])
            before = audit.read_bytes()
            retained = root / "retained.json"
            retained.write_bytes(subprocess.run([cli, "audit", "verify-chain", "--output", "json"],
                                 env=env, capture_output=True, check=True).stdout)
            checkpoint = json.loads(retained.read_bytes())
            assert checkpoint["record_count"] == len(before.splitlines())
            assert checkpoint["sha256"] == hashlib.sha256(before.splitlines()[-1]).hexdigest()
            archive = root / "preserved.jsonl"

            def recover(digest, confirm=True, zero_bytes=zeros, count=checkpoint["record_count"]):
                command = [cli, "audit", "recover-tail", "--archive", archive,
                           "--checkpoint-count", str(count),
                           "--checkpoint-sha256", digest]
                if zero_bytes:
                    command.extend(["--zero-tail-bytes", str(zero_bytes)])
                if confirm:
                    command.append("--confirm-data-loss")
                return subprocess.run(command, env=env, capture_output=True, timeout=10).returncode
            limit = resource.RLIMIT_FSIZE
            old = resource.prlimit(child.pid, limit)
            resource.prlimit(child.pid, limit, (len(before)+extra, old[1]))
            try:
                reply = post(path, read, 503)
                assert "plaintext" not in reply and message not in json.dumps(reply)
            finally:
                resource.prlimit(child.pid, limit, old)
            for who in (admin, key, admin):
                status, reply = request(port, "POST", path, who, read)
                assert status == 503 and "plaintext" not in reply
            assert audit.read_bytes().startswith(before) and audit.stat().st_size == len(before)+extra
            health = request(port, "GET", "/health", "")[0]
            assert health == 503
            damaged = audit.read_bytes()
            assert recover(checkpoint["sha256"]) != 0 and not archive.exists()
            start = time.monotonic()
            assert exact(gateway)
            recovery_seconds = time.monotonic() - start
            assert recovery_seconds < 30
            status, reply = request(gateway, "POST", path, key, read)
            assert status == 401 and "plaintext" not in (reply or {})
            assert exact(gateway, withdraw["api_key"])
            assert request(standby[0], "DELETE", "/api/auth/keys/"+withdraw["key_id"], admin)[0] == 200
            status, reply = request(gateway, "POST", path, withdraw["api_key"], read)
            assert status == 401 and "plaintext" not in (reply or {})
            hidden = root / "offline"
            shared.rename(hidden)
            try:
                status, reply = request(gateway, "POST", path, admin, read)
                assert status == 503 and "plaintext" not in reply
            finally:
                hidden.rename(shared)
            assert exact(gateway)
            assert audit.read_bytes() == damaged
            child.terminate()
            child.wait(timeout=10)

            def verify():
                return subprocess.run([cli, "audit", "verify-chain"], env=env,
                                      capture_output=True, timeout=10).returncode

            if zeros:
                # Model the original VM's zero-filled extension on this stopped fixture only.
                # The write failure above is real EFBIG, not a claim of reproducing guest EIO.
                assert extra == 0
                with audit.open("r+b") as f:
                    f.truncate(len(before)+zeros)
                damaged = before + bytes(zeros)
                assert audit.read_bytes() == damaged
                assert recover(checkpoint["sha256"], zero_bytes=0) != 0
                assert recover(checkpoint["sha256"], zero_bytes=zeros-1) != 0
            assert (verify() == 0) == (extra == zeros == 0)
            if extra or zeros:
                result = subprocess.run([api], env=dict(env, CITADEL_PORT="0"),
                                        capture_output=True, timeout=10)
                assert result.returncode != 0 and b"Audit chain recovery failed" in result.stderr
                assert recover(checkpoint["sha256"], False) != 0
                assert recover("0"*64) != 0
                stale = hashlib.sha256(before.splitlines()[-2]).hexdigest()
                assert recover(stale, count=checkpoint["record_count"]-1) != 0
                assert audit.read_bytes() == damaged and not archive.exists()
                archive.write_bytes(b"preserve")
                assert recover(checkpoint["sha256"]) != 0 and archive.read_bytes() == b"preserve"
                assert audit.read_bytes() == damaged
                archive = root / "new-evidence.jsonl"
                assert recover(checkpoint["sha256"]) == 0
                assert archive.read_bytes() == damaged and archive.stat().st_mode & 0o077 == 0
                assert audit.read_bytes() == before
            assert verify() == 0
            rejoin = dict(env, CITADEL_AUDIT_CHECKPOINT_PATH=str(retained))
            recovered = stack.enter_context(server_process(api, data, rejoin))
            assert pool.enroll(*recovered)
            standby[1].terminate()
            standby[1].wait(timeout=10)
            assert exact(gateway)
            status, reply = request(gateway, "POST", path, key, read)
            assert status == 401 and "plaintext" not in (reply or {})
            status, reply = request(gateway, "POST", path, withdraw["api_key"], read)
            assert status == 401 and "plaintext" not in (reply or {})
            assert verify() == 0 and audit.stat().st_size > len(before)
            recovered[1].terminate()
            recovered[1].wait(timeout=10)
            status, reply = request(gateway, "POST", path, admin, read)
            assert status == 503 and "plaintext" not in reply
        return dict(extra_bytes=extra, health=health, failure_status=503, repeated_denials=3,
                    gateway_seconds=recovery_seconds, authority_loss_denied=True,
                    zero_tail_bytes=zeros, archived=bool(extra or zeros), exact_after_rejoin=True, revoked_after_rejoin=401)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    api, cli = (Path(p).resolve() for p in sys.argv[1:])
    print(json.dumps(dict(sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (api, cli)},
                          tests=[rehearse(api, cli, n, z) for n, z in ((0, 0), (8, 0), (0, 328))])))
