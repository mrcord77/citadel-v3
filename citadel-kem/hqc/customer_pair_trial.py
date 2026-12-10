"""Import both customer components and recover one pre-import record on disposable Linux."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.request

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from dual_custody import combine, check
from release_lease import update
from native_api import request, server

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import managed_import


def grant(witness, version, digest, signers):
    start = int(time.time()) - 2
    window = [str(start), str(start + 600)]
    args = [(witness / "witness-id").read_text(), version, digest, *window]
    signatures = [subprocess.check_output([*cmd, "sign-release", path, *args], text=True).strip()
                  for cmd, path in signers]
    update(witness, version, digest, dict(start=start, end=start + 600, signatures=signatures))
    return digest


def exercise_http(base, api, endpoints, signers):
    wrapper = base / "start-api"
    wrapper.write_text("#!/bin/sh\nexec " + shlex.join(check.as_uid(check.APPLICATION, api)) + "\n")
    wrapper.chmod(0o755)
    store = base / "api-data"
    store.mkdir(mode=0o700)
    os.chown(store, check.APPLICATION, check.APPLICATION)
    master, admin = os.urandom(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
    with server(wrapper, store, env) as port:
        parent = None
        for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
            body = dict(name=kind, key_type=kind)
            if parent:
                body["parent_id"] = parent
            if kind == "DataEncrypting":
                body["record_suite"] = "xwing-hqc1-v51-experimental"
            status, result = request(port, "POST", "/api/keys", admin, body)
            assert status == 201, (kind, status)
            parent = result["key_id"]
            assert request(port, "POST", f"/api/keys/{parent}/activate", admin, {})[0] == 200
            if kind == "Domain":
                domain = parent
        status, result = request(port, "POST", "/api/auth/keys", admin,
                                 dict(name="billing", allowed_domains=[domain], scopes=["record-read", "record-write"]))
        assert status == 201
        token = result["api_key"]
    x, h = endpoints
    manifest = base / "bindings.json"
    manifest.write_text(json.dumps([dict(domain=domain, key_id=parent, socket=str(x[0]), version=x[1],
                                         hqc=dict(socket=str(h[0]), version=h[1]))]))
    with server(wrapper, store, dict(env, CITADEL_KEM_BINDINGS=str(manifest))) as port:
        message = "billing invoice\x00\u2603"
        fields = dict(aad="customer-import", context="billing")
        url = f"http://127.0.0.1:{port}/api/v2/keys/{parent}/records/invoice/encrypt"
        req = urllib.request.Request(url, data=json.dumps(dict(fields, plaintext=message)).encode(),
                                     headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as response:
            blob = json.load(response)
            targets = [response.headers[f"citadel-{name}-ciphertext-sha256"] for name in ("xwing", "hqc")]
        def read():
            return request(port, "POST", "/api/v2/records/invoice/decrypt", token, dict(fields, blob=blob))
        assert read()[0] == 503
        for i, (_, version, witness) in enumerate(endpoints):
            grant(witness, version, targets[i], signers)
            if i == 0:
                assert read()[0] == 503
        assert read() == (200, {"plaintext": message})
        for i, (_, version, witness) in enumerate(endpoints):
            update(witness, version, targets[i], None)
            assert read()[0] == 503
            grant(witness, version, targets[i], signers)
        assert read() == (200, {"plaintext": message})
        print("PASS native HTTP stored invoice: zero or one approved provider 503, both 200 with exact plaintext, withdrawing either 503, both restored 200")


def run(provider, rust, hqc, signer, api):
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as data, tempfile.TemporaryDirectory(dir="/dev/shm") as retained:
        base, witnesses = Path(data), Path(retained)
        for path in (base, witnesses):
            path.chmod(0o711)
        signers, pins = [], []
        for uid in (49060, 49061):
            directory = base / str(uid)
            directory.mkdir()
            os.chown(directory, uid, uid)
            path = directory / "seed"
            cmd = check.as_uid(uid, signer)
            pins.append(subprocess.check_output([*cmd, "keygen", path], text=True).strip())
            signers.append((cmd, path))
        assert pins[0] != pins[1]

        cases = []
        public_keys, ciphertexts, shared_secrets = [], [], []
        for algorithm, client, uid in (("xwing", rust, 49051), ("hqc-1-v5.1", hqc, 49054)):
            customer = base / (algorithm + "-customer")
            customer.mkdir()
            seed = customer / "raw-seed"
            seed.write_bytes(os.urandom(32))
            subprocess.run([client, "customer-public", customer, algorithm], check=True)
            public = (customer / "public").read_bytes()
            version = algorithm + "-" + hashlib.sha256(public).hexdigest()
            subprocess.run([client, algorithm, customer], check=True)
            payload = base / (algorithm + "-payload")
            payload.mkdir()
            (payload / "public").write_bytes(public)
            subprocess.run([client, algorithm, payload], check=True)
            public_keys.append(public)
            ciphertexts.append((payload / "ciphertext").read_bytes())
            shared_secrets.append((payload / "sender-secret").read_bytes())
            cases.append((algorithm, client, uid, customer, version))

        message = b"Citadel customer invoice\x00" + os.urandom(97)
        nonce = os.urandom(12)
        aad = b"customer-import/pair/v1"
        sealed = AESGCM(combine(shared_secrets, ciphertexts, public_keys)).encrypt(nonce, message, aad)
        del shared_secrets
        os.umask(0o022)
        endpoints = []
        for algorithm, client, uid, customer, version in cases:
            root = base / algorithm
            witness = witnesses / algorithm
            witness.mkdir(mode=0o755)
            witness.chmod(0o755)
            subprocess.run([provider, "init-witness", witness], check=True)
            job = managed_import.create(root, "customer", algorithm, version, provider, client, uid,
                                        check.APPLICATION, "none", custody="release",
                                        witness=witness, verification=customer)
            envelope = customer / "wrapped"
            subprocess.run([provider, "import-wrap", job["job_public"], customer / "raw-seed",
                            envelope, job["job_public_sha256"]], check=True)
            def activate():
                return managed_import.activate(root, "customer", envelope)
            try:
                activate()
            except subprocess.CalledProcessError:
                assert not (root / "publication/current.json").exists()
            else:
                raise AssertionError("unapproved release import published")
            slot = witness / version
            pins_file = slot / "release-keys.json"
            pins_file.write_text(json.dumps({"public_keys": pins}))
            pins_file.chmod(0o444)
            probe = (customer / "ciphertext").read_bytes()
            grant(witness, version, hashlib.sha256(probe).hexdigest(), signers)
            activate()
            assert json.loads((root / "publication/current.json").read_text())["version"] == version
            sock = root / "operations/customer/socket"
            endpoints.append((sock, version, witness))

        received, leases = [], []
        for (sock, version, witness), ct in zip(endpoints, ciphertexts):
            check.request(sock, version, "decapsulate", ct, status=403)
            leases.append(grant(witness, version, hashlib.sha256(ct).hexdigest(), signers))
            received.append(check.request(sock, version, "decapsulate", ct))
        key = combine(received, ciphertexts, public_keys)
        assert AESGCM(key).decrypt(nonce, sealed, aad) == message
        for i, (sock, version, witness) in enumerate(endpoints):
            update(witness, version, leases[i], None)
            check.request(sock, version, "decapsulate", ciphertexts[i], status=403)
            other_sock, other_version, _ = endpoints[1-i]
            assert check.request(other_sock, other_version, "decapsulate", ciphertexts[1-i]) == received[1-i]
            grant(witness, version, leases[i], signers)
        print("PASS customer X-Wing and HQC imports, exact pre-import record, separate payload approvals, and withdrawal at either provider")
        exercise_http(base, api, endpoints, signers)


if __name__ == "__main__":
    # Run inside a disposable PID namespace so exiting also stops the managed services.
    run(*map(os.path.abspath, sys.argv[1:]))
