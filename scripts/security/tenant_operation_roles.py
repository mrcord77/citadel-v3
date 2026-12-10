"""Check single-scope credential permissions using two real tenant key hierarchies."""

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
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


def exercise(api, cli, root):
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
            cases = [
                ("record-write", enc, msg),
                ("record-read", dec, read),
                ("data-encrypt", sym + "encrypt", binary),
                ("data-decrypt", sym + "decrypt", unwrap),
                ("mac-sign", mac_path + "sign", material),
                ("mac-verify", mac_path + "verify", verify),
            ]
            tenants.append((domain, cases, invoice, tag, ctx))
        for role in ROLES:
            actor = accepted(
                "/api/auth/keys",
                admin,
                dict(name=role, scopes=[role], allowed_domains=[tenants[0][0]]),
            )
            for index, (_, cases, invoice, tag, ctx) in enumerate(tenants):
                for permission, route, payload in cases:
                    status, body = post(route, actor["api_key"], payload)
                    granted = index == 0 and (
                        role in (permission, "admin")
                        or role == "encrypt"
                        and permission in ("data-encrypt", "data-decrypt")
                    )
                    label = (role, "own" if index == 0 else "other", permission)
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
                        elif permission == "data-decrypt":
                            assert (
                                bytes.fromhex(body["plaintext_hex"]).decode() == invoice
                            ), label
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
    return dict(
        result="PASS",
        cases=results,
        api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("api", "cli", "receipt"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    with tempfile.TemporaryDirectory() as temp:
        result = exercise(args.api.resolve(), args.cli.resolve(), Path(temp))
    args.receipt.write_text(json.dumps(result, indent=2))
