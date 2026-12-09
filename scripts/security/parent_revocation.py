"""Verify wrapping-key revocation through real HTTP stored-invoice requests.

All 32 original invoices must read exactly before their KEK is revoked and
return an opaque HTTP 400 afterwards, including after restarting the service.
A sibling hierarchy remains readable. Only decisions and binary hashes are
retained. Run with API, CLI and a new output directory as positional arguments.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("api", type=Path)
parser.add_argument("cli", type=Path)
parser.add_argument("output", type=Path)
args = parser.parse_args()
args.output.mkdir(exist_ok=False)
decisions = []
result = dict(
    passed=False,
    api_sha256=hashlib.sha256(args.api.read_bytes()).hexdigest(),
    cli_sha256=hashlib.sha256(args.cli.read_bytes()).hexdigest(),
    decisions=decisions,
)


def save():
    (args.output / "result.json").write_text(json.dumps(result, indent=2) + "\n")


def require(name, condition, **details):
    decisions.append(dict(case=name, passed=bool(condition), **details))
    save()
    if not condition:
        raise AssertionError(name)


with tempfile.TemporaryDirectory(prefix="citadel-parent-lifecycle-") as temporary:
    root = Path(temporary)
    (root / "shared").mkdir()
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    os.environ.update(
        CITADEL_A5_LOCAL=str(root / "local"),
        CITADEL_A5_SHARED=str(root / "shared"),
        CITADEL_A5_PORT=str(port),
        CITADEL_A5_API=str(args.api.resolve()),
        CITADEL_A5_CLI=str(args.cli.resolve()),
    )
    # The existing fixture module reads these paths when it is imported.
    import distributed_credential_guest as guest

    try:
        prepared = guest.prepare()
        require("prepare", prepared["records"] == 32 and prepared["distinct_messages"] == 32)
        guest.start()
        state = json.loads((root / "shared/fixture/state.json").read_bytes())
        status, dek = guest.call("GET", "/api/keys/" + state["key_id"])
        require("inspect-victim-dek", status == 200 and bool(dek.get("parent_id")), status=status)
        parent = dek["parent_id"]
        status, kek = guest.call("GET", "/api/keys/" + parent)
        require("inspect-victim-kek", status == 200 and kek.get("key_type") == "KeyEncrypting", status=status)

        control_parent = state["domain"]
        for kind in ("KeyEncrypting", "DataEncrypting"):
            status, body = guest.call(
                "POST", "/api/keys",
                body=dict(key_type=kind, name="healthy-" + kind, parent_id=control_parent),
            )
            require("generate-control-" + kind, status == 201, status=status)
            control_parent = body["key_id"]
            status, _ = guest.call("POST", f"/api/keys/{control_parent}/activate", body={})
            require("activate-control-" + kind, status == 200, status=status)

        control_plaintext = "independent healthy invoice\x00\u03bb"
        status, control_blob = guest.call(
            "POST", f"/api/v1/keys/{control_parent}/records/invoice/encrypt",
            body=dict(plaintext=control_plaintext, aad="billing", context="a5"),
        )
        require("encrypt-control", status == 200, status=status)

        def control_read(label):
            status, body = guest.call(
                "POST", "/api/v1/records/invoice/decrypt", "reader",
                dict(blob=control_blob, aad="billing", context="a5"),
            )
            exact = body == {"plaintext": control_plaintext}
            require(label, status == 200 and exact, status=status, exact=exact)

        def denied_reads(label):
            for index in range(32):
                status, body = guest.call(
                    "POST", "/api/v1/records/invoice/decrypt", "reader",
                    dict(blob=state["records"][index], aad="billing", context="a5"),
                )
                plaintext_returned = isinstance(body, dict) and "plaintext" in body
                opaque = isinstance(body, dict) and body.get("error") == "operation failed"
                require(
                    label + "-" + str(index),
                    status == 400 and opaque and not plaintext_returned,
                    status=status, opaque=opaque, plaintext_returned=plaintext_returned,
                )

        for index in range(32):
            decision = guest.execute(dict(action="read", index=index, token="reader"))
            require(
                "victim-before-" + str(index),
                decision == dict(status=200, exact=True), **decision,
            )
        control_read("control-before")

        # revoke_key returns 200. decrypt_for uses the same opaque 400 response
        # for failed hierarchy validation and failed decryption.
        status, body = guest.call(
            "POST", f"/api/keys/{parent}/revoke",
            body={"reason": "synthetic HTTP parent-revocation regression"},
        )
        require("revoke-wrapping-kek", status == 200 and body == {"status": "revoked"}, status=status)
        denied_reads("victim-after")
        control_read("control-after")
        guest.stop()
        guest.start()
        denied_reads("victim-restart")
        control_read("control-restart")
        result["passed"] = True
        save()
    except BaseException as error:
        result["error_type"] = type(error).__name__
        save()
        raise
    finally:
        guest.stop()

print(json.dumps(dict(passed=result["passed"], checks=len(decisions), api_sha256=result["api_sha256"])))
