"""Exercise opt-in checksums and a separate Go client on live versioned public keys."""

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from clean_restore_guest import create
from replica_revocation import request, server


def exercise(api, client, work):
    admin = secrets.token_hex(24)
    master = secrets.token_bytes(32)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(
        CITADEL_ENV="production",
        CITADEL_MASTER_KEY=master.hex(),
        CITADEL_REPLAY_STORE="file",
        CITADEL_API_KEY_HASH=hmac.new(
            master, admin.encode(), hashlib.sha256
        ).hexdigest(),
        CITADEL_RATE_LIMIT_BURST="10000",
    )
    profiles = (
        ("Signing", "ml-dsa-65", "FIPS-204-raw"),
        ("MlDsa87", "ml-dsa-87", "FIPS-204-raw"),
        ("Ed25519", "ec-sign-ed25519", "RFC-8032-raw"),
        ("EcdsaP256", "ec-sign-p256-sha256", None),
        ("EcdsaP384", "ec-sign-p384-sha384", None),
        ("EcdsaSecp256k1", "ec-sign-secp256k1-sha256", None),
        ("RsaOaep3072Sha256", "rsa-decrypt-oaep-3072-sha256", None),
        ("RsaPss3072Sha256", "rsa-sign-pss-3072-sha256", None),
        ("RsaPkcs13072Sha256", "rsa-sign-pkcs1-3072-sha256", None),
    )
    checks = []
    with server(api, work / "data", env) as port:
        top = create(port, admin, "root", "Root")
        domain = create(port, admin, "domain", "Domain", top)
        parent = create(port, admin, "wrap", "KeyEncrypting", domain)
        for kind, algorithm, raw_format in profiles:
            key = create(port, admin, kind, kind, parent)
            assert request(port, "POST", f"/api/keys/{key}/rotate", admin, {})[0] == 200
            formats = [
                ("spki-der", "SubjectPublicKeyInfo-DER"),
                ("spki-pem", "SubjectPublicKeyInfo-PEM"),
            ]
            if raw_format:
                formats.append(("raw", raw_format))
            for version in (1, 2):
                path = f"/api/v2/kms/keys/{key}/versions/{version}/public-key"
                invalid = Request(
                    f"http://127.0.0.1:{port}{path}?checksum=crc32",
                    headers={"Authorization": "Bearer " + admin},
                )
                try:
                    with urlopen(invalid, timeout=5):
                        raise AssertionError("invalid checksum selector was accepted")
                except HTTPError as error:
                    with error:
                        assert error.code == 400
                for query, expected_format in formats:
                    status, legacy = request(
                        port, "GET", path + "?format=" + query, admin, None
                    )
                    assert status == 200 and "crc32c" not in legacy
                    status, value = request(
                        port,
                        "GET",
                        path + "?format=" + query + "&checksum=crc32c",
                        admin,
                        None,
                    )
                    assert (
                        status == 200
                        and {k: v for k, v in value.items() if k != "crc32c"} == legacy
                    )
                    cmd = [
                        client,
                        "-key",
                        key,
                        "-version",
                        str(version),
                        "-algorithm",
                        algorithm,
                        "-format",
                        expected_format,
                    ]

                    def consume(body):
                        return subprocess.run(
                            cmd,
                            input=json.dumps(body).encode(),
                            capture_output=True,
                            timeout=5,
                        )

                    result = consume(value)
                    expected = (
                        value["public_key_pem"].encode()
                        if query == "spki-pem"
                        else bytes.fromhex(value["public_key_hex"])
                    )
                    assert result.returncode == 0 and result.stdout == expected, (
                        kind,
                        query,
                        result.stderr,
                    )
                    if query != "raw":
                        subprocess.run(
                            [
                                "openssl",
                                "pkey",
                                "-pubin",
                                "-inform",
                                query[5:].upper(),
                                "-noout",
                            ],
                            input=result.stdout,
                            check=True,
                            capture_output=True,
                        )
                    altered = bytearray(expected)
                    altered[-1] ^= 1
                    changed = dict(value, sha256=hashlib.sha256(altered).hexdigest())
                    if query == "spki-pem":
                        changed["public_key_pem"] = altered.decode()
                    else:
                        changed["public_key_hex"] = altered.hex()
                    controls = {
                        "no crc": legacy,
                        "wrong CRC": dict(value, crc32c=value["crc32c"] ^ 1),
                        "wrong resource": dict(value, key_id="0" * 32),
                        "wrong version": dict(value, version=3),
                        "wrong algorithm": dict(value, algorithm="unexpected"),
                        "wrong encoding": dict(value, encoding="invalid"),
                        "wrong size": dict(value, public_key_bytes=1),
                        "wrong SHA": dict(value, sha256="00" * 32),
                        "changed bytes with recomputed SHA": changed,
                    }
                    for name, control in controls.items():
                        rejected = consume(control)
                        assert rejected.returncode != 0 and not rejected.stdout, (
                            kind,
                            query,
                            name,
                        )
                    checks.append(
                        dict(
                            algorithm=algorithm,
                            version=version,
                            format=expected_format,
                            bytes=len(expected),
                            crc32c=value["crc32c"],
                            sha256=value["sha256"],
                            denied=list(controls),
                        )
                    )
    return dict(
        result="PASS",
        exports=checks,
        api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
        verifier_sha256=hashlib.sha256(client.read_bytes()).hexdigest(),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("api", "client", "receipt"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    with tempfile.TemporaryDirectory() as temp:
        result = exercise(args.api.resolve(), args.client.resolve(), Path(temp))
    args.receipt.write_text(json.dumps(result, indent=2))
