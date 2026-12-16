"""Java interoperability against disposable keys and the actual module."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

repo = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(repo / "scripts/security"))
from location_admission import environment
from replica_revocation import server, request

api, cli, module, jdk, output = [Path(value).resolve() for value in sys.argv[1:]]
output.mkdir(parents=True, exist_ok=True)
options = ["--add-modules", "jdk.crypto.cryptoki", "--add-exports", "jdk.crypto.cryptoki/sun.security.pkcs11.wrapper=ALL-UNNAMED"]
subprocess.run([str(jdk / "bin/javac"), *options, "-d", str(output), str(Path(__file__).with_name("Client.java"))], check=True)
subprocess.run([str(jdk / "bin/javac"), "-d", str(output), str(Path(__file__).with_name("ProviderProbe.java"))], check=True)
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    admin = secrets.token_hex(32)
    env = environment(root, secrets.token_hex(32), admin)
    data = root / "data"
    subprocess.run([str(cli), "backup", "init-revocations"], env=dict(env, CITADEL_DATA_DIR=str(data)), check=True, capture_output=True)
    with server(api, data, env) as port:
        def post(route, body, expected=200):
            status, result = request(port, "POST", route, admin, body)
            if status != expected:
                raise RuntimeError((route, status))
            return result
        def create(kind, parent=None):
            body = dict(name="Java fixture", key_type=kind)
            if parent:
                body["parent_id"] = parent
            key = post("/api/keys", body, 201)["key_id"]
            post(f"/api/keys/{key}/activate", {})
            return key
        domain = create("Domain", create("Root"))
        ed = create("ec-sign-ed25519", create("KeyEncrypting", domain))
        rsa_sign = create("rsa-sign-pkcs1-3072-sha256", create("KeyEncrypting", domain))
        reader = post("/api/auth/keys", dict(name="Java", allowed_domains=[domain], scopes=["read", "sign"]), 201)["api_key"]
        client_env = dict(os.environ, CITADEL_TOKEN_PORT=str(port), CITADEL_TOKEN_ED25519=ed)
        status, public = request(port, "GET", f"/api/v2/kms/keys/{rsa_sign}/versions/1/public-key?format=spki-pem", reader)
        if status != 200:
            raise RuntimeError(("public key", status))
        public = serialization.load_pem_public_key(public["public_key_pem"].encode())
        ca = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Citadel synthetic Java fixture")])
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Disposable local CA")])
        now = datetime.now(timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public)
                       .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
                       .not_valid_after(now+timedelta(hours=1)).sign(ca, hashes.SHA256()))
        cert_path = output / "rsa-sign.der"
        cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.DER))
        client_env.update(CITADEL_TOKEN_RSASIGN=rsa_sign, CITADEL_TOKEN_RSASIGN_CERT=str(cert_path))
        command = [str(jdk / "bin/java"), *options, "-cp", str(output), "Client", str(module)]
        result = subprocess.run(command, input=reader + "\n", env=client_env, capture_output=True, text=True, timeout=60)
        (output / "java.stdout").write_text(result.stdout)
        (output / "java.stderr").write_text(result.stderr)
        receipt = dict(result="PASS" if result.returncode == 0 else "FAIL", returncode=result.returncode,
                       scope="JDK native Ed25519 binding and SunPKCS11 RSA provider, independent verification, concurrency and revocation",
                       sha256={path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (api, cli, module, Path(__file__), Path(__file__).with_name("Client.java"))})
        (output / "receipt.json").write_text(json.dumps(receipt, indent=2))
        config = output / "provider.cfg"
        config.write_text("name = Citadel\nlibrary = " + str(module) + "\nslot = 1\n")
        with (output / "provider.stdout").open("w") as log, subprocess.Popen(
                [str(jdk / "bin/java"), "-cp", str(output), "ProviderProbe", str(config)],
                env=client_env, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.PIPE,
                text=True) as probe:
            probe.stdin.write(reader + "\n")
            probe.stdin.flush()
            deadline = time.monotonic() + 40
            while probe.poll() is None and "READY\n" not in (output / "provider.stdout").read_text():
                if time.monotonic() > deadline:
                    probe.kill()
                    raise RuntimeError("Java provider progress timeout")
                time.sleep(.02)
            if probe.poll() is None:
                post(f"/api/keys/{rsa_sign}/revoke", dict(reason="Java control"))
                _, errors = probe.communicate("REVOKED\n", timeout=30)
            else:
                _, errors = probe.communicate(timeout=5)
            stdout = (output / "provider.stdout").read_text()
        (output / "provider.stderr").write_text(errors)
        receipt["provider_probe"] = dict(returncode=probe.returncode, stdout=stdout, stderr=errors)
        receipt["provider_application_usable"] = (probe.returncode == 0 and "PASS revoked key denied" in stdout)
        if result.returncode == 0 and not receipt["provider_application_usable"]:
            receipt["result"] = "PASS_NATIVE_BINDING_ONLY_PROVIDER_APPLICATION_GAP"
        receipt["sha256"]["ProviderProbe.java"] = hashlib.sha256(Path(__file__).with_name("ProviderProbe.java").read_bytes()).hexdigest()
        (output / "receipt.json").write_text(json.dumps(receipt, indent=2))
        print(json.dumps(receipt, indent=2))
        if result.returncode:
            print(result.stderr)
            sys.exit(result.returncode)
        if not receipt["provider_application_usable"]:
            sys.exit(1)
