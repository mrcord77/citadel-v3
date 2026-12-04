"""Black-box offline wrapping migration with multi-version records and a fresh restore."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from replica_revocation import request, server


def exercise(api, cli, root):
    source, restored = root / "source", root / "restored"
    master, token = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_RATE_LIMIT_BURST="2000",
               CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, token.encode(), hashlib.sha256).hexdigest())
    for role in ("REVOCATION", "CHECKPOINT"):
        path = root / role
        path.mkdir()
        env["CITADEL_" + role + "_DIR"] = str(path)

    def command(store, *args, expected=0):
        result = subprocess.run([cli, *args], env=dict(env, CITADEL_DATA_DIR=str(store)),
                                text=True, capture_output=True)
        assert result.returncode == expected, (args[0:2], result.returncode, result.stderr)
        return result.stdout

    def post(route, body, expected=200):
        code, data = request(port, "POST", route, token, body)
        assert code == expected, (route, code)
        return data

    def create(kind, parent=None, **opts):
        body = dict(key_type=kind, name=kind, **opts)
        if parent:
            body["parent_id"] = parent
        kid = post("/api/keys", body, 201)["key_id"]
        post(f"/api/keys/{kid}/activate", {})
        return kid

    records = []
    def write(kid):
        rid = str(len(records))
        plain = secrets.token_hex(24)
        blob = post(f"/api/v1/keys/{kid}/records/{rid}/encrypt", dict(plaintext=plain, aad="a", context="c"))
        records.append((rid, blob, plain))

    def check_records():
        for rid, blob, plain in records:
            data = post(f"/api/v1/records/{rid}/decrypt", dict(blob=blob, aad="a", context="c"))
            assert data["plaintext"] == plain

    def metadata(kid):
        return json.loads((source / "keys" / (kid + ".json")).read_text())

    command(source, "backup", "init-revocations")
    with server(api, source, env) as port:
        root_id = create("Root")
        domain = create("Domain", root_id)
        old = create("KeyEncrypting", domain)
        new = create("KeyEncrypting", domain, wrapping_suite="p384-mlkem1024")
        outsider = create("KeyEncrypting", create("Domain", root_id))
        children = [create("DataEncrypting", old) for _ in range(2)]
        for kid in children:
            write(kid)
            post(f"/api/keys/{kid}/rotate", {})
            write(kid)

    def migrate(dest, *args, expected=0):
        return command(source, "key", "migrate-parent", "--from", old, "--to", dest, *args, expected=expected)

    migrate(outsider, expected=1)
    # Damage the later version of the first child. The earlier version must not be committed alone.
    first = min(children)
    path = source / "keys" / (first + ".json")
    original = path.read_bytes()
    damaged = metadata(first)
    damaged["versions"][1]["secret_key_hex"] = "ckw:00"
    path.write_text(json.dumps(damaged))
    try:
        migrate(new, expected=1)
        assert metadata(first) == damaged
        assert metadata(max(children))["parent_id"] == old
    finally:
        path.write_bytes(original)
    assert "migrated=1 remaining=1" in migrate(new, "--max-children", "1", expected=2)
    assert sorted(metadata(k)["parent_id"] for k in children) == sorted([old, new])
    with server(api, source, env) as port:
        check_records()
        post(f"/api/keys/{new}/rotate", {})
    assert "migrated=1 remaining=0" in migrate(new)
    before = [metadata(k) for k in children]
    assert "migrated=0 remaining=0" in migrate(new)
    assert before == [metadata(k) for k in children]
    with server(api, source, env) as port:
        for kid in children:
            post(f"/api/keys/{kid}/rotate", {})
            write(kid)
            meta = metadata(kid)
            assert meta["parent_id"] == new and len(meta["versions"]) == 3
            for version in meta["versions"]:
                assert version["wrapping_key_id"] == new
                material = version["secret_key_hex"]
                assert material.startswith("ckw:")
                encoded = material[4:]
                assert bytes.fromhex(encoded)[6] == 0xA4
        post(f"/api/keys/{old}/revoke", {"reason": "migration completed"})
        post(f"/api/keys/{old}/destroy", {})
        check_records()
    archive = root / "keys.bak"
    command(source, "backup", "create", archive)
    command(restored, "backup", "restore", archive)
    with server(api, restored, env) as port:
        check_records()
    print("PASS six records across three child generations, two destination KEK versions, retirement and restore")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        exercise(*[str(Path(arg).resolve()) for arg in sys.argv[1:]], Path(temp))
