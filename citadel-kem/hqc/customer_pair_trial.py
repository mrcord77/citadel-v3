"""Import both customer components and recover one pre-import record on disposable Linux."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from dual_custody import combine, check
from release_lease import update

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import managed_import


def grant(witness, version, ciphertext, signers):
    digest = hashlib.sha256(ciphertext).hexdigest()
    start = int(time.time()) - 2
    window = [str(start), str(start + 600)]
    args = [(witness / "witness-id").read_text(), version, digest, *window]
    signatures = [subprocess.check_output([*cmd, "sign-release", path, *args], text=True).strip()
                  for cmd, path in signers]
    update(witness, version, digest, dict(start=start, end=start + 600, signatures=signatures))
    return digest


def run(provider, rust, hqc, signer):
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
            grant(witness, version, probe, signers)
            activate()
            assert json.loads((root / "publication/current.json").read_text())["version"] == version
            sock = root / "operations/customer/socket"
            endpoints.append((sock, version, witness))

        received, leases = [], []
        for (sock, version, witness), ct in zip(endpoints, ciphertexts):
            check.request(sock, version, "decapsulate", ct, status=403)
            leases.append(grant(witness, version, ct, signers))
            received.append(check.request(sock, version, "decapsulate", ct))
        key = combine(received, ciphertexts, public_keys)
        assert AESGCM(key).decrypt(nonce, sealed, aad) == message
        for i, (sock, version, witness) in enumerate(endpoints):
            update(witness, version, leases[i], None)
            check.request(sock, version, "decapsulate", ciphertexts[i], status=403)
            other_sock, other_version, _ = endpoints[1-i]
            assert check.request(other_sock, other_version, "decapsulate", ciphertexts[1-i]) == received[1-i]
            grant(witness, version, ciphertexts[i], signers)
        print("PASS customer X-Wing and HQC imports, exact pre-import record, separate payload approvals, and withdrawal at either provider")


if __name__ == "__main__":
    # Run inside a disposable PID namespace so exiting also stops the managed services.
    run(*map(os.path.abspath, sys.argv[1:]))
