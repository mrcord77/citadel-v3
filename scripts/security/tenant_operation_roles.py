"""Check single-scope credential permissions using two real tenant key hierarchies."""

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile

from clean_restore_guest import create
from replica_revocation import request, server


ROLES = (
    "read",
    "record-read",
    "record-write",
    "encrypt",
    "data-encrypt",
    "data-decrypt",
    "sign",
    "asymmetric-decrypt",
    "mac-sign",
    "mac-verify",
    "outbox-deliver",
    "key-handle",
    "manage",
    "admin",
)


def exercise(api, cli, root, permission_inspection=False):
    admin = secrets.token_hex(24)
    master = secrets.token_bytes(32)
    data = root / "data"
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(
        CITADEL_ENV="production",
        CITADEL_MASTER_KEY=master.hex(),
        CITADEL_REPLAY_STORE="file",
        CITADEL_DATA_DIR=str(data),
        CITADEL_RATE_LIMIT_BURST="10000",
        CITADEL_API_KEY_HASH=hmac.new(
            master, admin.encode(), hashlib.sha256
        ).hexdigest(),
    )
    for key, name in (
        ("CITADEL_REVOCATION_DIR", "journal"),
        ("CITADEL_CHECKPOINT_DIR", "checkpoint"),
    ):
        (root / name).mkdir()
        env[key] = str(root / name)
    subprocess.run(
        [cli, "backup", "init-revocations"], env=env, check=True, capture_output=True
    )
    results = []
    inspections = []
    with server(api, data, env) as port:

        def post(route, token, payload):
            return request(port, "POST", route, token, payload)

        def accepted(route, token, payload):
            status, body = post(route, token, payload)
            assert status in (200, 201), (route, status)
            return body

        root_key = create(port, admin, "root", "Root")
        tenants = []
        for label in ("A", "B"):
            domain = create(port, admin, label, "Domain", root_key)
            parent = create(port, admin, "wrap", "KeyEncrypting", domain)
            record = create(port, admin, "record", "DataEncrypting", parent)
            aes = create(port, admin, "aes", "Symmetric", parent)
            mac = create(port, admin, "mac", "Mac", parent)
            invoice = "Invoice " + label + " " + secrets.token_hex(8)
            enc = f"/api/v1/keys/{record}/records/invoice/encrypt"
            dec = "/api/v1/records/invoice/decrypt"
            ctx = dict(aad="usd", context="billing")
            msg = dict(ctx, plaintext=invoice)
            read = dict(ctx, blob=accepted(enc, admin, msg))
            sym = f"/api/v2/kms/keys/{aes}/symmetric-"
            binary = dict(plaintext_hex=invoice.encode().hex(), aad_hex="ff")
            unwrap = dict(blob=accepted(sym + "encrypt", admin, binary), aad_hex="ff")
            mac_path = f"/api/v2/kms/keys/{mac}/mac-"
            material = dict(payload_hex=invoice.encode().hex())
            tag = accepted(mac_path + "sign", admin, material)
            verify = dict(
                material, key_version=tag["key_version"], mac_hex=tag["mac_hex"]
            )
            rsa = create(port, admin, "invoice RSA", "RsaOaep3072Sha256", parent)
            signing = create(port, admin, "invoice Ed25519", "Ed25519", parent)
            pub = f"/api/v2/kms/keys/{signing}/versions/1/public-key?format=spki-pem"
            signing_pem = root / (label + "-signing.pem")
            rsa_pem = root / (label + "-rsa.pem")
            for path, resource in (
                (signing_pem, pub),
                (rsa_pem, pub.replace(signing, rsa)),
            ):
                status, metadata = request(port, "GET", resource, admin, None)
                assert status == 200 and metadata["version"] == 1
                path.write_text(metadata["public_key_pem"])
            message_file = root / (label + "-invoice")
            message_file.write_bytes(invoice.encode())
            ciphertext = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-encrypt",
                    "-pubin",
                    "-inkey",
                    rsa_pem,
                    "-pkeyopt",
                    "rsa_padding_mode:oaep",
                    "-pkeyopt",
                    "rsa_oaep_md:sha256",
                    "-pkeyopt",
                    "rsa_mgf1_md:sha256",
                    "-in",
                    message_file,
                ],
                capture_output=True,
                check=True,
            ).stdout
            cases = [
                ("record-write", enc, msg),
                ("record-read", dec, read),
                ("data-encrypt", sym + "encrypt", binary),
                ("data-decrypt", sym + "decrypt", unwrap),
                ("mac-sign", mac_path + "sign", material),
                ("mac-verify", mac_path + "verify", verify),
                (
                    "sign",
                    f"/api/v2/kms/keys/{signing}/sign-message",
                    dict(message_hex=invoice.encode().hex()),
                ),
                (
                    "asymmetric-decrypt",
                    f"/api/v2/kms/keys/{rsa}/asymmetric-decrypt",
                    dict(key_version=1, ciphertext_hex=ciphertext.hex()),
                ),
                ("read", pub, None),
            ]
            inspection_keys = {
                "record-read": record,
                "record-write": record,
                "data-encrypt": aes,
                "data-decrypt": aes,
                "mac-sign": mac,
                "mac-verify": mac,
                "sign": signing,
                "asymmetric-decrypt": rsa,
                "read": signing,
            }
            tenants.append(
                (domain, cases, invoice, tag, ctx, signing_pem, message_file, inspection_keys)
            )
        for role in ROLES:
            actor = accepted(
                "/api/auth/keys",
                admin,
                dict(name=role, scopes=[role], allowed_domains=[tenants[0][0]]),
            )
            for index, (
                _,
                cases,
                invoice,
                tag,
                ctx,
                signing_pem,
                message_file,
                inspection_keys,
            ) in enumerate(tenants):
                for permission, route, payload in cases:
                    status, body = request(
                        port,
                        "GET" if payload is None else "POST",
                        route,
                        actor["api_key"],
                        payload,
                    )
                    granted = index == 0 and (
                        role in (permission, "admin")
                        or role == "encrypt"
                        and permission in ("data-encrypt", "data-decrypt", "sign")
                    )
                    label = (role, "own" if index == 0 else "other", permission)
                    if permission_inspection:
                        kid = inspection_keys[permission]
                        metadata = data / "keys" / (kid + ".json")
                        before = metadata.read_bytes()
                        inspected = accepted(
                            f"/api/v2/kms/keys/{kid}/test-permissions",
                            actor["api_key"],
                            {"permissions": [permission]},
                        )
                        assert inspected == {
                            "permissions": [permission] if granted else [],
                            "basis": "current-credential-domain-resource-policy",
                        }, (label, inspected)
                        assert metadata.read_bytes() == before, label
                        inspections.append(
                            dict(
                                role=role,
                                target=label[1],
                                permission=permission,
                                grants=inspected["permissions"],
                                material_unchanged=True,
                            )
                        )
                    if granted:
                        assert status == 200, (label, status)
                        if permission == "record-write":
                            value = accepted(cases[1][1], admin, dict(ctx, blob=body))
                            assert value["plaintext"] == invoice, label
                        elif permission == "data-encrypt":
                            value = accepted(
                                cases[3][1], admin, dict(aad_hex="ff", blob=body)
                            )
                            assert (
                                bytes.fromhex(value["plaintext_hex"]).decode()
                                == invoice
                            ), label
                        elif permission == "record-read":
                            assert body["plaintext"] == invoice, label
                        elif permission in ("data-decrypt", "asymmetric-decrypt"):
                            assert (
                                bytes.fromhex(body["plaintext_hex"]).decode() == invoice
                            ), label
                        elif permission == "sign":
                            signature_file = root / "signature"
                            signature_file.write_bytes(
                                bytes.fromhex(body["signature_hex"])
                            )
                            subprocess.run(
                                [
                                    "openssl",
                                    "pkeyutl",
                                    "-verify",
                                    "-rawin",
                                    "-pubin",
                                    "-inkey",
                                    signing_pem,
                                    "-sigfile",
                                    signature_file,
                                    "-in",
                                    message_file,
                                ],
                                capture_output=True,
                                check=True,
                            )
                        elif permission == "read":
                            assert body["public_key_pem"] == signing_pem.read_text(), (
                                label
                            )
                        elif permission == "mac-sign":
                            assert body["mac_hex"] == tag["mac_hex"], label
                        else:
                            assert body["valid"] is True, label
                    else:
                        assert status in (400, 403, 404), (label, status)
                        assert not isinstance(body, dict) or not set(body).intersection(
                            {
                                "plaintext",
                                "plaintext_hex",
                                "ciphertext_hex",
                                "mac_hex",
                                "signature_hex",
                                "public_key_pem",
                                "valid",
                            }
                        ), label
                    results.append(
                        dict(
                            role=role,
                            target=label[1],
                            permission=permission,
                            authorized=granted,
                            status=status,
                        )
                    )
        if permission_inspection:
            kid = tenants[0][-1]["data-encrypt"]
            inspect_path = f"/api/v2/kms/keys/{kid}/test-permissions"
            requested = [
                "sign", "read", "manage", "data-encrypt", "data-decrypt",
                "asymmetric-decrypt", "mac-sign", "mac-verify", "record-read", "record-write",
            ]
            all_grants = accepted(inspect_path, admin, {"permissions": requested})
            assert all_grants["permissions"] == sorted(requested)
            manager = accepted(
                "/api/auth/keys", admin,
                dict(name="inspect-manager", scopes=["manage"], allowed_domains=[tenants[0][0]]),
            )
            assert accepted(inspect_path, manager["api_key"], {"permissions": ["manage", "sign"]})["permissions"] == ["manage"]
            accepted(f"/api/keys/{kid}/rotate", manager["api_key"], {})
            foreign = tenants[1][-1]["data-encrypt"]
            assert accepted(f"/api/v2/kms/keys/{foreign}/test-permissions", manager["api_key"], {"permissions": ["manage"]})["permissions"] == []
            assert post(f"/api/keys/{foreign}/rotate", manager["api_key"], {})[0] == 403
            inspections.append(dict(control="management-and-deterministic-permission-order", result="PASS"))
            test_actor = accepted(
                "/api/auth/keys",
                admin,
                dict(
                    name="inspection-revocation",
                    scopes=["read"],
                    allowed_domains=[tenants[0][0]],
                ),
            )
            for payload in (
                {"permissions": ["admin"]},
                {"permissions": ["read", "read"]},
                {"permissions": ["unknown"]},
                {"permissions": ["read"], "principal": "someone-else"},
            ):
                status, _ = post(inspect_path, test_actor["api_key"], payload)
                assert status == 400, (payload, status)
            unknown = "/api/v2/kms/keys/" + "0" * 32 + "/test-permissions"
            assert accepted(unknown, test_actor["api_key"], {"permissions": ["read"]})["permissions"] == []
            assert post(inspect_path, "", {"permissions": ["read"]})[0] == 401
            payload = json.dumps({"permissions": ["read"]}).encode()
            with socket.create_connection(("127.0.0.1", port), timeout=10) as held:
                headers = (
                    f"POST {inspect_path} HTTP/1.1\r\nHost: localhost\r\n"
                    f"Authorization: Bearer {test_actor['api_key']}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(payload)}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
                )
                held.sendall(headers.encode())
                with held.makefile("rb") as stream:
                    assert stream.readline().split()[1] == b"100"
                    assert stream.readline() == b"\r\n"
                    code, _ = request(port, "DELETE", "/api/auth/keys/" + test_actor["key_id"], admin)
                    assert code == 200
                    held.sendall(payload)
                    assert stream.readline().split()[1] == b"401"
                    stream.read()
            assert post(inspect_path, test_actor["api_key"], {"permissions": ["read"]})[0] == 401
            inspections.append(dict(control="revoke-after-authentication-before-body", result="PASS"))
    return dict(
        result="PASS",
        cases=results,
        permission_inspections=inspections,
        api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("api", "cli", "receipt"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--permission-inspection", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    with tempfile.TemporaryDirectory() as temp:
        result = exercise(
            args.api.resolve(), args.cli.resolve(), Path(temp), args.permission_inspection
        )
    args.receipt.write_text(json.dumps(result, indent=2))
