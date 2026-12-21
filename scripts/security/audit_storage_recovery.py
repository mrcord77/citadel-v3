"""Linux loopback rehearsal. Limit only the disposable child API's file growth."""
import hashlib
import json
from pathlib import Path
import resource
import secrets
import sys
import subprocess
import tempfile

from location_admission import environment
from replica_revocation import request, server_process


def rehearse(api, cli, extra):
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
        with server_process(launcher, data, env) as (port, child):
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
            before = audit.read_bytes()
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
        def verify():
            return subprocess.run([cli, "audit", "verify-chain"], env=env,
                                  capture_output=True, timeout=10).returncode
        assert (verify() == 0) == (extra == 0)
        if extra:
            result = subprocess.run([api], env=dict(env, CITADEL_PORT="0"),
                                    capture_output=True, timeout=10)
            assert result.returncode != 0 and b"Audit chain recovery failed" in result.stderr
            assert audit.stat().st_size == len(before)+extra
        else:
            with server_process(api, data, env) as (port, _):
                assert post(path, read)["plaintext"] == message
                status, reply = request(port, "POST", path, key, read)
                assert status == 401 and "plaintext" not in reply
            assert verify() == 0 and audit.stat().st_size > len(before)
        return dict(extra_bytes=extra, health=health, failure_status=503, repeated_denials=3,
                    restart="refused partial record" if extra else "exact read and revoked denial")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    api, cli = (Path(p).resolve() for p in sys.argv[1:])
    print(json.dumps(dict(sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (api, cli)},
                          tests=[rehearse(api, cli, n) for n in (0, 8)])))
