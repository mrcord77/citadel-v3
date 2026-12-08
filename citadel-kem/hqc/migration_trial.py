"""Exercise application-layer dual custody on real Citadel stored records in a disposable DB.
Arguments: SERVICE XWING_CLIENT HQC_CLIENT API NATIVE_WRAPPER. This is a lab migration fixture.
"""
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dual_custody import check, combine, provider

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO / "scripts/security"), str(REPO / "examples")]
from replica_revocation import request, server
from migrate_records_sqlite import migrate


def run(base, witness):
    service, xwing, hqc, api, native = map(os.path.abspath, sys.argv[1:])
    admin = secrets.token_hex(24)
    master = secrets.token_bytes(32)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_MASTER_KEY=master.hex(), CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
    base.chmod(0o711)
    witness.chmod(0o711)
    with contextlib.ExitStack() as stack:
        providers = []
        for name, client, uid in [("xwing", xwing, 49051), ("hqc-1-v5.1", hqc, 49054)]:
            sock, ver, restore = stack.enter_context(provider(base/name, witness/name, name, uid, service))
            pk = check.request(sock, ver, "public-key")
            assert ver == name + "-" + hashlib.sha256(pk).hexdigest()
            providers.append((name, client, sock, ver, pk, restore))
        pks = [p[4] for p in providers]
        def post(route, body, who=admin, expected=200):
            code, result = request(port, "POST", route, who, body)
            assert code == expected, (route, code, expected)
            return result
        def create(kind, parent=None):
            spec = dict(name=kind, key_type=kind)
            if parent:
                spec["parent_id"] = parent
            key = post("/api/keys", spec, expected=201)["key_id"]
            post(f"/api/keys/{key}/activate", {})
            return key
        def credential(domain, scopes):
            return post("/api/auth/keys", dict(name="fixture", scopes=scopes, allowed_domains=[domain]),
                        expected=201)["api_key"]
        def write(kid, rid, text, token):
            return post(f"/api/v1/keys/{kid}/records/{rid}/encrypt", dict(plaintext=text, **fields), token)
        def read(rid, blob, token, expected=200):
            return post(f"/api/v1/records/{rid}/decrypt", dict(blob=blob, **fields), token, expected)
        def aad(rid):
            return json.dumps(["citadel-hqc-lab-01", domain, dest, rid, fields["aad"], fields["context"],
                               *[p[3] for p in providers]], separators=(",", ":")).encode()
        def seal(rid, text):
            cts, sender = [], []
            for name, client, _, _, pk, _ in providers:
                with tempfile.TemporaryDirectory(dir=base) as tmp:
                    work = Path(tmp)
                    (work/"public").write_bytes(pk)
                    subprocess.run([client, name, work], check=True)
                    cts.append((work/"ciphertext").read_bytes())
                    sender.append((work/"sender-secret").read_bytes())
            m, dek = secrets.token_bytes(12), secrets.token_bytes(32)
            wrapped = subprocess.check_output([native], input=b"".join([*sender, *cts, *pks, dek, aad(rid)]))
            assert len(wrapped) == 60
            payload = AESGCM(dek).encrypt(m, text.encode(), aad(rid))
            return json.dumps([x.hex() for x in [*cts, wrapped, m+payload]])
        def recover(rid, blob, token):
            ct1, ct2, wrapped, payload = map(bytes.fromhex, json.loads(read(rid, blob, token)["plaintext"]))
            cts = [ct1, ct2]
            keys = [check.request(p[2], p[3], "decapsulate", ct) for p, ct in zip(providers, cts)]
            dek = AESGCM(combine(keys, cts, pks)).decrypt(wrapped[:12], wrapped[12:], aad(rid))
            return AESGCM(dek).decrypt(payload[:12], payload[12:], aad(rid)).decode()
        def convert(rid, args):
            old = read(rid, args["blob"], both)["plaintext"]
            blob = write(dest, rid, seal(rid, old), both)
            assert recover(rid, blob, both) == old
            return blob

        data = base/"primary"
        fields = dict(aad="customer", context="invoices")
        final = {"a":"first\0record", "b":"concurrent revision", "c":"final record"}
        with server(api, data, env) as port, sqlite3.connect(base/"records.db") as db:
            root = create("Root")
            domain = create("Domain", root)
            outsider = create("Domain", root)
            parent = create("KeyEncrypting", domain)
            source, dest = create("DataEncrypting", parent), create("DataEncrypting", parent)
            both = credential(domain, ["record-read","record-write"])
            other = credential(outsider, ["record-read"])
            reader = credential(domain, ["record-read"])
            db.execute("CREATE TABLE records(id TEXT PRIMARY KEY, revision INTEGER, blob TEXT, aad TEXT, context TEXT)")
            for rid, text in final.items():
                original = write(source, rid, "original revision" if rid=="b" else text, both)
                db.execute("INSERT INTO records VALUES(?,0,?,?,?)", (rid,json.dumps(original),*fields.values()))
            db.commit()
            with sqlite3.connect(base/"pre-migration.db") as historical:
                db.backup(historical)
            assert migrate(db, dest, convert, limit=1) == (1,0)
        # Both application and service close between batches.
        with server(api, data, env) as port, sqlite3.connect(base/"records.db") as db:
            def race(rid, args):
                assert rid == "b"
                candidate = convert(rid,args)
                with sqlite3.connect(base/"records.db") as writer:
                    writer.execute("UPDATE records SET revision=revision+1,blob=? WHERE id=?",
                                   (json.dumps(write(source,rid,final[rid],both)),rid))
                return candidate
            assert migrate(db, dest, race, limit=1) == (0,1)
            assert migrate(db, dest, convert) == (2,0)
            assert migrate(db, dest, convert) == (0,0)
            # A destination ID alone says nothing about the inner protection.
            # Exercise a native-only row that the existing worker would skip.
            saved = db.execute("SELECT blob FROM records WHERE id='a'").fetchone()[0]
            unprotected = write(dest, "a", "native-only negative control", both)
            with db:
                db.execute("UPDATE records SET blob=?, revision=revision+1 WHERE id='a'", (json.dumps(unprotected),))
            assert migrate(db, dest, convert) == (0,0)
            try:
                recover("a", unprotected, reader)
            except ValueError:
                pass
            else:
                raise AssertionError("accepted a destination row without a combined envelope")
            with db:
                db.execute("UPDATE records SET blob=?, revision=revision+1 WHERE id='a'", (saved,))
            # Historical copies still require the former key. The live DB
            # alone cannot authorize its retirement.
            from retire_tenant_provider import scan
            with sqlite3.connect(base/"pre-migration.db") as historical:
                try:
                    scan(historical, source, providers[0][3])
                except ValueError as err:
                    assert "record still depends" in str(err)
                else:
                    raise AssertionError("expected the old backup to block retirement")
            post(f"/api/keys/{dest}/rotate", {})
            retired = write(source, "retired", "denied after retirement", both)
            post(f"/api/keys/{source}/revoke", {"reason":"lab migration complete"})
            read("retired", retired, both, 400)
        shutil.copytree(data, base/"restored")
        shutil.copy2(base/"records.db", base/"restored.db")
        for p in providers:
            p[5]()
        with server(api, base/"restored", env) as port, sqlite3.connect(base/"restored.db") as db:
            for rid, raw in db.execute("SELECT id,blob FROM records"):
                blob = json.loads(raw)
                assert recover(rid, blob, reader) == final[rid]
                read(rid, blob, other, 400)
                read(rid+"wrong", blob, reader, 400)
        print("PASS actual v1 API and SQLite application-layer trial: 3 exact restored records after rotation, 1 interrupted batch, 1 preserved concurrent edit, idempotent retry, wrong domain and record denied; native-only destination rejected; pre-migration backup still depends on old key")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as base, tempfile.TemporaryDirectory(dir="/dev/shm") as witness:
        os.umask(0o022)
        run(Path(base),Path(witness))
