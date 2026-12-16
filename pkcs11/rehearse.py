"""Run from the build directory with a disposable local service."""
import hashlib
if not __debug__:
    raise RuntimeError("Functional checks require assertions")
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/security"))
from location_admission import environment
from replica_revocation import server, request

api, cli = (Path(value).resolve() for value in sys.argv[1:])
module = Path("libcitadel-pkcs11.so").resolve()
client = Path("client").resolve()
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    admin = secrets.token_hex(32)
    env = environment(root, secrets.token_hex(32), admin)
    data = root / "data"
    subprocess.run([cli, "backup", "init-revocations"], env=dict(env, CITADEL_DATA_DIR=str(data)),
                   check=True, capture_output=True)
    with server(api, data, env) as port:
        def post(route, body, expected=200):
            status, value = request(port, "POST", route, admin, body)
            if status != expected:
                raise RuntimeError((route, status))
            return value

        def create(kind, parent=None):
            body = dict(name="token fixture", key_type=kind)
            if parent:
                body["parent_id"] = parent
            key = post("/api/keys", body, 201)["key_id"]
            post(f"/api/keys/{key}/activate", {})
            return key

        domain = create("Domain", create("Root"))
        parent = create("KeyEncrypting", domain)
        ed = create("ec-sign-ed25519", parent)
        rsa = create("rsa-decrypt-oaep-3072-sha256", parent)
        reader = post("/api/auth/keys", dict(name="client", allowed_domains=[domain],
                      scopes=["read", "sign", "asymmetric-decrypt"]), 201)["api_key"]
    with server(api, data, env) as port:
        client_env = dict(os.environ, CITADEL_TOKEN_PORT=str(port), CITADEL_TOKEN_ED25519=ed, CITADEL_TOKEN_RSA=rsa)
        listing = subprocess.check_output(["pkcs11-tool", "--module", module, "-L", "-M"],
                                          env=client_env, text=True)
        assert all(word in listing for word in ("Citadel", "EDDSA", "RSA-PKCS-OAEP"))
        for version in ("1", "2"):
            client_env.update(CITADEL_TOKEN_ED25519_VERSION=version, CITADEL_TOKEN_RSA_VERSION=version)
            with subprocess.Popen([client, module], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  env=client_env, text=True) as process:
                try:
                    process.stdin.write(reader + "\n")
                    process.stdin.flush()
                    assert select.select([process.stdout], [], [], 45)[0]
                    assert process.stdout.readline().strip() == "READY"
                    if version == "1":
                        post(f"/api/keys/{ed}/rotate", {})
                        post(f"/api/keys/{rsa}/rotate", {})
                    else:
                        post(f"/api/keys/{ed}/revoke", {"reason": "test complete"})
                    output, _ = process.communicate("V" if version == "1" else "R", timeout=20)
                    assert process.returncode == 0 and output.strip() == "PASS"
                finally:
                    if process.poll() is None:
                        process.kill()
    receipt = dict(result="PASS", versions=[1, 2], checks=["OpenSC discovery", "restart", "two sessions", "malformed PIN refused", "altered ciphertext refused", "private value refused",
                   "Ed25519 sign/verify", "buffered signature equality and split verification", "altered signature refused", "RSA-OAEP exact binary recovery",
                   "rotation refused on stale signing handle", "version two sign and decrypt", "signing key revocation between init and sign", "logout"])
    receipt["sha256"] = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (api, cli, module, client)}
    print(json.dumps(receipt, indent=2))
    Path("receipt.json").write_text(json.dumps(receipt, indent=2))
