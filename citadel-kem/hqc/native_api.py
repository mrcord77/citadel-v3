"""Disposable native tenant API policy rehearsal. Arguments: API HQC_PROVIDER."""

import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

from dual_custody import check, provider

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts/security"))
from replica_revocation import request, server

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples"))
from migrate_records_sqlite import migrate as batch
from retire_tenant_provider import retire
from provider_inventory import inspect as inspect_inventory, wrapping_dependencies
from export_wrapping_inventory import export
from archive_wrapping_key import (
    protect as protect_backup,
    recover as recover_backup,
    publish,
)


def capacity(port, token, fields, write, read, pairs, output):
    # Same release binary, request sizes, current key version, tenant and HTTP client.
    # Collect full round trips, including fresh connection and response parsing.
    pool = {}
    for profile, key in pairs:
        pool[profile] = []
        for i in range(16):
            msg = f"{i:02}:" + "x" * 1021
            blob = write(key, msg)
            pool[profile].append((dict(fields, blob=blob), msg))
    with output.open("x") as log:
        for concurrent in [1, 4]:
            for session, order in enumerate(
                [("xwing", "xwing"), ("xwing", "dual"), ("dual", "xwing")]
            ):
                for position, profile in enumerate(order):

                    def one(i):
                        payload, msg = pool[profile][i % 16]
                        start = time.perf_counter_ns()
                        code, result = request(port, "POST", read, token, payload)
                        elapsed = time.perf_counter_ns() - start
                        return elapsed, code, result == {"plaintext": msg}

                    with ThreadPoolExecutor(max_workers=concurrent) as workers:
                        warm = list(workers.map(one, range(16)))
                        assert all(code == 200 and exact for _, code, exact in warm)
                        start = time.perf_counter_ns()
                        rows = list(workers.map(one, range(64)))
                        duration = time.perf_counter_ns() - start
                    exact = sum(code == 200 and same for _, code, same in rows)
                    p95 = (
                        sorted(ns for ns, _, _ in rows)[math.ceil(0.95 * len(rows)) - 1]
                        / 1e6
                    )
                    log.write(
                        json.dumps(
                            dict(
                                concurrency=concurrent,
                                session=session,
                                position=position,
                                profile=profile,
                                exact=exact,
                                p95_ms=p95,
                                reads_per_second=1e9 * exact / duration,
                                samples=rows,
                            )
                        )
                        + "\n"
                    )
                    log.flush()
                    assert exact == len(rows)
    print("PASS every timed native HTTP read returned the original 1 KiB message")


def verify_approval(api, wrapper, store, key_file, policy, read, expected, external=None):
    trial = store.with_name("approval-trial")
    subprocess.run(["cp", "-a", str(store), str(trial)], check=True)
    live = dict(policy, CITADEL_DATA_DIR=str(trial), CITADEL_REQUIRE_CUSTODY_APPROVAL="1")
    public = {k: live[k] for k in ("CITADEL_DATA_DIR", "CITADEL_KEK_BINDINGS", "CITADEL_REQUIRE_CUSTODY_APPROVAL")}
    approvers = (49101, 49102)

    def invoke(uid, args, env, rejection=None):
        proc = subprocess.run(
            ["/usr/bin/setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups", api, *args],
            env=env, capture_output=True, text=True, timeout=30,
        )
        if rejection:
            assert proc.returncode != 0 and rejection in proc.stderr, (args, proc.stderr)
        else:
            assert proc.returncode == 0, (args, proc.stderr)
        return proc.stdout

    def review(action, env=public):
        result = json.loads(invoke(approvers[0], ["--custody-proposal", action], env))
        assert result["store"] == str(trial) and result["action"] == action
        return result["sha256"]

    def approve(uid, digest):
        invoke(uid, ["--approve-custody", digest], public)

    service = check.APPLICATION
    migrate = ["--migrate-live-keks"]
    denied = "two current matching custody approvals required"
    original = (trial / "keys" / key_file.name).read_bytes()
    invoke(service, migrate, live, "required custody enrollment missing")
    anchor = trial.with_name(trial.name + ".custody")
    anchor.mkdir(mode=0o755)
    for name, uid in zip(("first", "second"), approvers):
        slot = anchor / name
        slot.touch(mode=0o644)
        os.chown(slot, uid, uid)
    for uid, forbidden in ((approvers[0], "second"), (approvers[1], "first"), (service, "first"), (service, "second")):
        probe = subprocess.run([
            "/usr/bin/setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
            sys.executable, "-c",
            "import sys; open(sys.argv[1], 'r+b').close()", str(anchor / forbidden),
        ], capture_output=True, text=True, timeout=10)
        assert probe.returncode != 0 and "Permission denied" in probe.stderr
    migration = review("migrate")
    serving = review("serve")
    assert migration != serving
    invoke(service, ["--approve-custody", migration], public, "not an enrolled custodian")
    invoke(service, migrate, live, denied)
    approve(approvers[0], migration)
    invoke(service, migrate, live, denied)
    assert (trial / "keys" / key_file.name).read_bytes() == original
    assert not (anchor / "second").read_bytes()
    approve(approvers[1], migration)
    invoke(service, migrate, live)
    wrapped = json.loads((trial / "keys" / key_file.name).read_bytes())
    assert all(isinstance(v["secret_key_hex"], dict) for v in wrapped["versions"])
    invoke(service, [], live, denied)
    for uid in approvers:
        approve(uid, serving)
    with server(wrapper, trial, live) as port:
        assert read(port) == expected
    altered = {k: v for k, v in live.items() if k != "CITADEL_KEK_BINDINGS"}
    altered_public = {k: v for k, v in public.items() if k != "CITADEL_KEK_BINDINGS"}
    invoke(service, [], altered, denied)
    approve(approvers[0], review("serve", altered_public))
    invoke(service, [], altered, denied)
    invoke(service, [], live, denied)
    approve(approvers[0], serving)
    with server(wrapper, trial, live) as port:
        assert read(port) == expected
    trial_key = trial / "keys" / key_file.name
    converted = trial_key.read_bytes()
    trial_key.write_bytes(original)
    invoke(service, [], altered, denied)
    with server(wrapper, trial, live) as port:
        assert read(port)[0] == 400
    trial_key.write_bytes(converted)
    with server(wrapper, trial, live) as port:
        assert read(port) == expected
    if external is not None:
        external(api, trial, trial_key, original, live, altered, serving,
                 review("serve", altered_public), migration, approve, approvers, read, expected)
    print("PASS fenced restore: legacy KEK bytes refused under approved live policy; dropping bindings denied at startup; converted bytes restored the exact record")
    print("PASS two-custodian activation: missing enrollment, zero/one approval, service self-approval, action reuse and unilateral binding removal denied; dual-approved migration wrapped every KEK version and returned exact tenant plaintext after restart")


def run(base, witnesses, disabled, api_binary, service_binary, measurement=None, external=None, release_trial=None, staged_trial=None):
    base.chmod(0o711)
    witnesses.chmod(0o711)
    api = shutil.copy(api_binary, base / "api")
    service = shutil.copy(service_binary, base / "provider")
    wrapper = base / "start-api"
    wrapper.write_text(
        f"#!/bin/sh\nexec /usr/bin/setpriv --reuid={check.APPLICATION} --regid={check.APPLICATION} --clear-groups {api}\n"
    )
    wrapper.chmod(0o755)
    data = base / "data"
    data.mkdir(mode=0o700)
    os.chown(data, check.APPLICATION, check.APPLICATION)
    admin, master = secrets.token_hex(24), secrets.token_bytes(32)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(
        CITADEL_ENV="production",
        CITADEL_MASTER_KEY=master.hex(),
        CITADEL_REPLAY_STORE="file",
        CITADEL_API_KEY_HASH=hmac.new(
            master, admin.encode(), hashlib.sha256
        ).hexdigest(),
    )
    # This fixture tests key policy, including bursts of expected denials.
    env.update(CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="2000")

    def post(route, body, token=admin, expected=200):
        status, result = request(port, "POST", route, token, body)
        assert status == expected, (route, status, expected)
        return result

    def key(kind, parent=None, suite=None):
        body = dict(name=kind, key_type=kind)
        if parent:
            body["parent_id"] = parent
        if suite:
            body["record_suite"] = suite
        kid = post("/api/keys", body, expected=201)["key_id"]
        post(f"/api/keys/{kid}/activate", {})
        return kid

    def credential(dom, scopes):
        return post(
            "/api/auth/keys",
            dict(name="fixture", allowed_domains=[dom], scopes=scopes),
            expected=201,
        )["api_key"]

    with server(wrapper, data, env) as port:
        root = key("Root")
        domain = key("Domain", root)
        other = key("Domain", root)
        kek = key("KeyEncrypting", domain)
        source = key("DataEncrypting", kek)
        dual = key("DataEncrypting", kek, "xwing-hqc1-v51-experimental")
        previous_dual = key("DataEncrypting", kek, "xwing-hqc1-v51-experimental")
        writer = credential(domain, ["record-write", "encrypt"])
        reader = credential(domain, ["record-read"])
        both = credential(domain, ["record-read", "record-write"])
        outsider = credential(other, ["record-read"])
    # An independent source tree prevents the archived KEK from being its own
    # recovery dependency. Only encrypted KEK metadata goes to the recovery API.
    source_data = base / "independent-source"
    source_data.mkdir(mode=0o700)
    os.chown(source_data, check.APPLICATION, check.APPLICATION)
    source_master = secrets.token_bytes(32)
    source_env = dict(
        env,
        CITADEL_MASTER_KEY=source_master.hex(),
        CITADEL_API_KEY_HASH=hmac.new(
            source_master, admin.encode(), hashlib.sha256
        ).hexdigest(),
    )
    with server(wrapper, source_data, source_env) as port:
        independent_root = key("Root")
        assert independent_root != root
        separate_domain = key("Domain", independent_root)
        archived_kek = key("KeyEncrypting", separate_domain)
        archived_dek = key("DataEncrypting", archived_kek)
        source_token = credential(separate_domain, ["record-read", "record-write"])
        sample = post(
            f"/api/v1/keys/{archived_dek}/records/cold/encrypt",
            dict(plaintext="from the cold KEK backup", aad="a", context="restore"),
            source_token,
        )
        post(f"/api/keys/{archived_kek}/rotate", {})
    key_file = source_data / "keys" / (archived_kek + ".json")
    backup_bytes = key_file.read_bytes()
    fields = dict(aad="tenant field", context="billing")
    message = "invoice\0\u2603"
    body = dict(fields, plaintext=message)
    v1 = f"/api/v1/keys/{dual}/records/invoice/encrypt"
    v2 = v1.replace("/v1/", "/v2/")
    read = "/api/v2/records/invoice/decrypt"
    migrate = "/api/v2/records/invoice/migrate"
    with contextlib.ExitStack() as stack:
        endpoints = []
        for name, algo, uid in [
            ("x", "xwing", 49051),
            ("h", "hqc-1-v5.1", 49054),
            ("old", "xwing", 49055),
            ("previous-hqc", "hqc-1-v5.1", 49056),
            ("previous-xwing", "xwing", 49057),
        ]:
            factory = release_trial.provider if release_trial is not None and name in ("x", "h") else provider
            endpoints.append(stack.enter_context(factory(base / name, witnesses / name, algo, uid, service)))
        x, h, old, previous_hqc, previous_x = endpoints
        row = dict(
            domain=domain,
            key_id=dual,
            version=x[1],
            socket=str(x[0]),
            hqc=dict(version=h[1], socket=str(h[0])),
        )
        oldrow = dict(domain=domain, key_id=source, version=old[1], socket=str(old[0]))
        previous_row = dict(
            row,
            key_id=previous_dual,
            version=previous_x[1],
            socket=str(previous_x[0]),
            hqc=dict(version=previous_hqc[1], socket=str(previous_hqc[0])),
        )
        manifest = base / "bindings.json"
        manifest.write_text(json.dumps([row, oldrow, previous_row]))
        configured = dict(env, CITADEL_KEM_BINDINGS=str(manifest))
        with contextlib.ExitStack() as primary:
            port = primary.enter_context(server(wrapper, data, configured))
            if release_trial is not None:
                if staged_trial is not None:
                    staged_trial(base,witnesses,(x,h),port,source,dual,fields,both,reader,writer)
                release_trial(base, witnesses, service, (x,h), port, v2, body,
                              writer, read, fields, reader, outsider, message, data, configured, wrapper, primary)
                return
            if measurement is not None:

                def write(kid, text):
                    return post(
                        v2.replace(dual, kid), dict(fields, plaintext=text), writer
                    )

                capacity(
                    port,
                    reader,
                    fields,
                    write,
                    read,
                    [("xwing", source), ("dual", dual)],
                    measurement,
                )
                return

            def backup_call(route, payload):
                return post(route, payload, both)

            key_archive = protect_backup(backup_bytes, dual, backup_call)
            archive_path = base / "retained-kek.json"
            publish(archive_path, json.dumps(key_archive).encode())
            try:
                protect_backup(backup_bytes, source, backup_call)
            except ValueError as error:
                assert "dual protection" in str(error)
            else:
                raise AssertionError("single-provider key used for recovery")
            blob = post(v2, body, writer)
            assert (
                blob["format"] == "citadel-record-xwing-hqc1-v51-exp01"
                and blob["hqc_version"] == h[1]
            )
            stored = dict(fields, blob=blob)
            assert post(read, stored, reader) == {"plaintext": message}
            post(read, stored, outsider, 400)
            post(read, dict(stored, aad="wrong"), reader, 400)
            post(read.replace("invoice", "other"), stored, reader, 400)
            post(read, dict(fields, blob=dict(blob, hqc_version=x[1])), reader, 400)
            post(v1, body, writer, 403)
            post(f"/api/keys/{dual}/encrypt", body, writer, 403)
            old_blob = post(v2.replace(dual, source), body, writer)
            old_v1 = post(v1.replace(dual, source), body, writer)
            post(
                migrate.replace("/v2/", "/v1/"),
                dict(fields, blob=old_v1, destination_key_id=dual),
                both,
                400,
            )
            for original in [old_blob, old_v1]:
                migration = dict(fields, blob=original, destination_key_id=dual)
                converted = post(migrate, migration, both)
                assert post(read, dict(fields, blob=converted), reader) == {
                    "plaintext": message
                }
                post(migrate, migration, writer, 403)
            post(migrate, dict(stored, destination_key_id=source), both, 403)
            # Rehearse retirement with real envelopes and an independently hashed cold backup.
            if disabled == 0:
                former_key, former_provider, former_blob = source, old, old_blob
            else:
                former_key, former_provider = previous_dual, previous_hqc
                former_blob = post(v2.replace(dual, previous_dual), body, writer)
            live = base / "retirement.db"
            backup = base / "retained.db"
            inventory = base / "inventory.json"
            with sqlite3.connect(live) as db, sqlite3.connect(backup) as archive:
                db.execute(
                    "CREATE TABLE records(id TEXT PRIMARY KEY,blob TEXT,aad TEXT,context TEXT)"
                )
                db.execute(
                    "INSERT INTO records VALUES(?,?,?,?)",
                    ("invoice", json.dumps(blob), fields["aad"], fields["context"]),
                )
                db.commit()
                db.backup(archive)
                archive.execute("UPDATE records SET blob=?", (json.dumps(former_blob),))

            def register():
                inventory.write_text(
                    json.dumps(
                        dict(
                            live=live.name,
                            backups=[
                                dict(
                                    path=backup.name,
                                    sha256=hashlib.sha256(
                                        backup.read_bytes()
                                    ).hexdigest(),
                                )
                            ],
                        )
                    )
                )

            def authenticate(fmt, rid, payload):
                route = f"/api/v{min(2, fmt)}/records/{rid}/decrypt"
                result = post(route, payload, reader)
                if rid == "invoice":
                    assert result == {"plaintext": message}
                return result

            def blocked(kid, version, reason):
                try:
                    retire(
                        inventory,
                        kid,
                        version,
                        lambda: sys.exit("unexpected provider disable"),
                        verify=authenticate,
                    )
                except ValueError as error:
                    assert reason in str(error), error
                else:
                    raise AssertionError("retirement should have stopped")

            register()
            # Keep a prior KEK version in the retained key inventory and
            # confirm its child relationship survives rotation of the parent.
            post(f"/api/keys/{kek}/rotate", {})
            status, keys = request(port, "GET", "/api/keys", admin)
            assert status == 200
            metadata = base / "keys.json"
            metadata.write_text(json.dumps(keys))

            def pin(path):
                return dict(
                    path=path.name, sha256=hashlib.sha256(path.read_bytes()).hexdigest()
                )

            wrap = base / "wrap.json"
            [root_file] = data.rglob(root + ".json")
            wrap.write_text(json.dumps(export(root_file.parent)))
            catalog = base / "scope.json"
            catalog.write_text(
                json.dumps(
                    dict(
                        format="citadel-provider-inventory-v1",
                        applications=[
                            dict(
                                name="tenant",
                                live=live.name,
                                retained=[backup.name],
                                inventory=inventory.name,
                                keys=pin(metadata),
                                bindings=pin(manifest),
                                key_stores=[pin(wrap)],
                                cold_key_archives=[pin(archive_path)],
                            )
                        ],
                    )
                )
            )

            def census(kid):
                return inspect_inventory(
                    catalog, kid, former_provider[1], authenticate
                )["dependencies"]

            assert {Path(r["store"]).name for r in census(kek) if "store" in r} == {
                live.name,
                backup.name,
            }
            assert [
                Path(r["store"]).name for r in census(former_key) if "store" in r
            ] == [backup.name]
            assert any(
                ref.get("key_archive") == archive_path.name
                for ref in census(archived_kek)
            )
            assert any(
                k == kek and v == 1
                for ref in census(kek)
                for k, v in ref.get("wrapping_chain", [])[1:]
            )
            # A pinned but incomplete historical graph must block the operation.
            prior = base / "historical-wrap.json"
            old_nodes = json.loads(wrap.read_text())
            prior.write_text(
                json.dumps(
                    [
                        node
                        for node in old_nodes
                        if (node["id"], node["version"]) != (kek, 1)
                    ]
                )
            )
            scope = json.loads(catalog.read_text())
            scope["applications"][0]["key_stores"].append(pin(prior))
            catalog.write_text(json.dumps(scope))
            try:
                census(former_key)
            except ValueError as error:
                assert "missing or cyclic wrapping version" in str(error)
            else:
                raise AssertionError("missing historical parent version was accepted")
            prior.write_text(json.dumps(old_nodes))
            scope["applications"][0]["key_stores"][-1] = pin(prior)
            catalog.write_text(json.dumps(scope))
            inventory.write_text(json.dumps(dict(live=live.name, backups=[])))
            try:
                census(former_key)
            except ValueError as error:
                assert "coverage mismatch" in str(error)
            else:
                raise AssertionError("omitted backup was accepted")
            register()
            for pinned in [x[1], h[1]]:
                blocked(former_key, pinned, "record still depends")
            blocked(former_key, former_provider[1], "record still depends")
            with sqlite3.connect(backup) as archive:
                replacement = post(
                    migrate,
                    dict(fields, blob=former_blob, destination_key_id=dual),
                    both,
                )
                archive.execute("UPDATE records SET blob=?", (json.dumps(replacement),))
            blocked(former_key, former_provider[1], "backup checksum mismatch")
            register()
            with sqlite3.connect(backup) as archive:
                archive.execute(
                    "UPDATE records SET blob=?",
                    (json.dumps(dict(replacement, payload_hex="00")),),
                )
            register()
            try:
                retire(
                    inventory,
                    former_key,
                    former_provider[1],
                    lambda: sys.exit("forged backup authorized retirement"),
                    verify=authenticate,
                )
            except AssertionError as error:
                assert error.args[0][1:] == (400, 200), error
            else:
                raise AssertionError("forged backup passed")
            with sqlite3.connect(backup) as archive:
                archive.execute("UPDATE records SET blob=?", (json.dumps(replacement),))
            register()
            remaining = census(former_key)
            assert any(r.get("binding") == former_key for r in remaining)
            assert all("store" not in r for r in remaining)

            def unexpected_disable():
                raise AssertionError("a live writer binding allowed disable")

            inspect_inventory(
                catalog,
                former_key,
                former_provider[1],
                authenticate,
                unexpected_disable,
            )
            print(
                "PASS catalog: parent references in both stores, backup-only dependency, omitted archive rejection, outstanding writer binding"
            )
            # No writer traffic during cutover. Start a reader with the target
            # binding removed; use that same manifest for the final inventory.
            next_manifest = base / "cutover.json"
            next_manifest.write_text(
                json.dumps(
                    [
                        entry
                        for entry in json.loads(manifest.read_text())
                        if entry["key_id"] != former_key
                    ]
                )
            )
            scope = json.loads(catalog.read_text())
            scope["applications"][0]["bindings"] = pin(next_manifest)
            catalog.write_text(json.dumps(scope))
            primary.close()
            cutover_data = base / "cutover-data"
            subprocess.run(["cp", "-a", str(data), str(cutover_data)], check=True)
            with server(
                wrapper,
                cutover_data,
                dict(configured, CITADEL_KEM_BINDINGS=str(next_manifest)),
            ) as recovery_port:

                def recovery_read(fmt, rid, payload):
                    route = f"/api/v{min(2, fmt)}/records/{rid}/decrypt"
                    status, result = request(
                        recovery_port, "POST", route, reader, payload
                    )
                    assert status == 200
                    if rid == "invoice":
                        assert result == {"plaintext": message}
                    return result

                def guarded_disable():
                    with sqlite3.connect(live, timeout=0) as contender:
                        try:
                            contender.execute("BEGIN IMMEDIATE")
                        except sqlite3.OperationalError as error:
                            assert "locked" in str(error)
                        else:
                            raise AssertionError(
                                "disable ran outside the live writer fence"
                            )
                    former_provider[2](disabled=True)

                assert not inspect_inventory(
                    catalog,
                    former_key,
                    former_provider[1],
                    recovery_read,
                    guarded_disable,
                )["dependencies"]
            # Reopen a fresh copy of the retained DB after disable and restart the reader.
            recovery_db = base / "restore-after-disable.db"
            shutil.copyfile(backup, recovery_db)
            with server(
                wrapper,
                cutover_data,
                dict(configured, CITADEL_KEM_BINDINGS=str(next_manifest)),
            ) as recovery_port:
                with sqlite3.connect(recovery_db) as archived:
                    for rid, raw, aad, context in archived.execute(
                        "SELECT id,blob,aad,context FROM records"
                    ):
                        recovery_read(
                            3, rid, dict(blob=json.loads(raw), aad=aad, context=context)
                        )
            port = primary.enter_context(server(wrapper, data, configured))
            # Restore the source into an empty KEK slot after old provider retirement.
            key_file.unlink()
            recovered_key = recover_backup(key_archive, backup_call)
            assert recovered_key == backup_bytes
            publish(key_file, recovered_key)
            os.chown(key_file, check.APPLICATION, check.APPLICATION)
            with server(wrapper, source_data, source_env) as restored_port:
                assert request(
                    restored_port,
                    "POST",
                    "/api/v1/records/cold/decrypt",
                    source_token,
                    dict(blob=sample, aad="a", context="restore"),
                ) == (200, {"plaintext": "from the cold KEK backup"})
            print(
                "PASS dual custody cold KEK recovery: independent hierarchy restarted and original application record decrypted"
            )
            post(read, dict(fields, blob=former_blob), reader, 503)
            for store in [live, backup]:
                with sqlite3.connect(store) as db:
                    actual = json.loads(
                        db.execute("SELECT blob FROM records").fetchone()[0]
                    )
                    authenticate(3, "invoice", dict(fields, blob=actual))
            print(
                f"PASS guarded retirement: both active pins blocked, old backup blocked, checksum and authentication enforced, {former_provider[1]} disabled, live and retained records recovered"
            )
            # Require an authenticated read before skipping an already migrated row.
            with sqlite3.connect(base / "records.db") as db:
                db.execute(
                    "CREATE TABLE records(id TEXT PRIMARY KEY,revision INTEGER,blob TEXT,aad TEXT,context TEXT)"
                )

                def source_record(rid, text):
                    return post(
                        v1.replace(dual, source).replace("invoice", rid),
                        dict(fields, plaintext=text),
                        writer,
                    )

                for rid in ["a", "b"]:
                    db.execute(
                        "INSERT INTO records VALUES(?,0,?,?,?)",
                        (
                            rid,
                            json.dumps(source_record(rid, message)),
                            fields["aad"],
                            fields["context"],
                        ),
                    )
                db.commit()

                def convert(rid, payload):
                    return post(migrate.replace("invoice", rid), payload, both)

                def verify(rid, payload):
                    return post(read.replace("invoice", rid), payload, reader)

                def execute(convert, limit=None):
                    return batch(
                        db, dual, convert, target_format=3, verify=verify, limit=limit
                    )

                assert execute(convert, 1) == (1, 0)
            with sqlite3.connect(base / "records.db") as db:

                def conflict(rid, payload):
                    result = convert(rid, payload)
                    assert rid == "b"
                    with sqlite3.connect(base / "records.db") as writer_db:
                        writer_db.execute(
                            "UPDATE records SET revision=revision+1,blob=? WHERE id=?",
                            (json.dumps(source_record(rid, "edited")), rid),
                        )
                    return result

                assert execute(conflict) == (0, 1)
                assert execute(convert) == (1, 0)
                assert execute(convert) == (0, 0)
                raw = db.execute("SELECT blob FROM records WHERE id='b'").fetchone()[0]
                amended = json.loads(raw)
                assert verify("b", dict(fields, blob=amended)) == {
                    "plaintext": "edited"
                }
                altered = dict(amended, payload_hex="00")
                db.execute(
                    "UPDATE records SET revision=revision+1,blob=? WHERE id='b'",
                    (json.dumps(altered),),
                )
                try:
                    execute(convert)
                except AssertionError as exc:
                    assert exc.args[0][1:] == (400, 200)
                else:
                    raise AssertionError("batch accepted a forged destination")

            post(f"/api/keys/{dual}/rotate", {})
            newer = post(v2, body, writer)
            assert (
                newer["protected_key"]["key_version"]
                > blob["protected_key"]["key_version"]
            )
        with server(wrapper, data, env) as port:
            post(v1, body, writer, 403)
        weakened = dict(row)
        del weakened["hqc"]
        manifest.write_text(json.dumps([weakened, oldrow]))
        with server(wrapper, data, configured) as port:
            post(v2, body, writer, 400)
        manifest.write_text(json.dumps([row, oldrow, previous_row]))
        for endpoint in [x, h]:
            endpoint[2]()
        restored = base / "restored-data"
        subprocess.run(["cp", "-a", str(data), str(restored)], check=True)
        with server(wrapper, restored, configured) as port:
            for item in [blob, newer]:
                assert post(read, dict(fields, blob=item), reader) == {
                    "plaintext": message
                }
            post(f"/api/keys/{source}/revoke", {"reason": "migration trial complete"})
            post(migrate, dict(fields, blob=old_v1, destination_key_id=dual), both, 400)
            # Convert the fenced source KEK, preserving its original domain envelope.
            before_pair = [
                stack.enter_context(
                    provider(base / name, witnesses / name, algorithm, uid, service)
                )
                for name, algorithm, uid in [
                    ("kek-x", "xwing", 49058),
                    ("kek-h", "hqc-1-v5.1", 49059),
                ]
            ]
            live_manifest = base / "live-parent.json"
            live_manifest.write_text(
                json.dumps(
                    [
                        dict(
                            row,
                            key_id=archived_kek,
                            domain=separate_domain,
                            version=before_pair[0][1],
                            socket=str(before_pair[0][0]),
                            hqc=dict(
                                version=before_pair[1][1], socket=str(before_pair[1][0])
                            ),
                        )
                    ]
                )
            )
            live_env = dict(source_env, CITADEL_KEK_BINDINGS=str(live_manifest))

            def source_read(source_port, blob=sample):
                return request(
                    source_port,
                    "POST",
                    "/api/v1/records/cold/decrypt",
                    source_token,
                    dict(blob=blob, aad="a", context="restore"),
                )

            expected = (200, {"plaintext": "from the cold KEK backup"})
            verify_approval(api, wrapper, source_data, key_file, live_env, source_read, expected, external)
            with server(wrapper, source_data, live_env) as source_port:
                assert source_read(source_port)[0] == 400

            def convert_parent(store=source_data, policy=None):
                subprocess.run(
                    [
                        "/usr/bin/setpriv",
                        f"--reuid={check.APPLICATION}",
                        f"--regid={check.APPLICATION}",
                        "--clear-groups",
                        api,
                        "--migrate-live-keks",
                    ],
                    env=dict(
                        live_env if policy is None else policy,
                        CITADEL_DATA_DIR=str(store),
                    ),
                    check=True,
                    timeout=30,
                )

            corrupt = json.loads(backup_bytes)
            assert len(corrupt["versions"]) == 2
            corrupt["versions"][1]["secret_key_hex"] = "ckw:00"
            key_file.write_text(json.dumps(corrupt))
            before = key_file.read_bytes()
            try:
                convert_parent()
            except subprocess.CalledProcessError:
                assert key_file.read_bytes() == before
            else:
                raise AssertionError("damaged second KEK version committed")
            key_file.write_bytes(backup_bytes)
            convert_parent()
            converted = key_file.read_bytes()
            assert isinstance(
                json.loads(converted)["versions"][0]["secret_key_hex"], dict
            )
            convert_parent()
            assert key_file.read_bytes() == converted
            live_rows = export(key_file.parent)
            for endpoint in before_pair:
                _, refs = wrapping_dependencies(
                    live_rows, archived_dek, "source-keys", endpoint[1]
                )
                assert any(ref.get("live_kek") == (archived_kek, 1) for ref in refs)
            sealed_archive = protect_backup(converted, dual, backup_call)
            assert recover_backup(sealed_archive, backup_call) == converted
            damaged = json.loads(converted)
            sealed = damaged["versions"][0]["secret_key_hex"]
            sealed["payload_hex"] = (
                "00" if sealed["payload_hex"][:2] != "00" else "01"
            ) + sealed["payload_hex"][2:]
            key_file.write_text(json.dumps(damaged))
            with server(wrapper, source_data, live_env) as source_port:
                assert source_read(source_port)[0] == 400
            key_file.write_bytes(converted)
            with server(wrapper, source_data, source_env) as source_port:
                assert source_read(source_port)[0] == 400
                assert (
                    request(
                        source_port,
                        "POST",
                        f"/api/keys/{archived_kek}/rotate",
                        admin,
                        {},
                    )[0]
                    != 200
                )
            assert key_file.read_bytes() == converted
            with server(wrapper, source_data, live_env) as source_port:
                assert source_read(source_port) == expected
                for kid in [archived_kek, archived_dek]:
                    assert (
                        request(
                            source_port, "POST", f"/api/keys/{kid}/rotate", admin, {}
                        )[0]
                        == 200
                    )
                code, second = request(
                    source_port,
                    "POST",
                    f"/api/v1/keys/{archived_dek}/records/cold/encrypt",
                    source_token,
                    dict(
                        plaintext=expected[1]["plaintext"], aad="a", context="restore"
                    ),
                )
                assert code == 200 and second["key_version"] != sample["key_version"]
            assert all(
                isinstance(v["secret_key_hex"], dict)
                for v in json.loads(key_file.read_bytes())["versions"]
            )
            retained_store = base / "retained-source"
            subprocess.run(
                ["cp", "-a", str(source_data), str(retained_store)], check=True
            )
            replacement_manifest = base / "next-live-parent.json"
            replacement_manifest.write_text(
                json.dumps([dict(row, key_id=archived_kek, domain=separate_domain)])
            )
            new_policy = dict(
                source_env, CITADEL_KEK_BINDINGS=str(replacement_manifest)
            )
            rebinding = dict(
                new_policy, CITADEL_KEK_PREVIOUS_BINDINGS=str(live_manifest)
            )
            for store in [source_data, retained_store]:
                prior = (store / "keys" / (archived_kek + ".json")).read_bytes()
                try:
                    convert_parent(store, new_policy)
                except subprocess.CalledProcessError:
                    assert (
                        store / "keys" / (archived_kek + ".json")
                    ).read_bytes() == prior
                else:
                    raise AssertionError(
                        "changed pins accepted without the previous authority"
                    )
                convert_parent(store, rebinding)
                exported = export(store / "keys")
                for old_endpoint in before_pair:
                    _, refs = wrapping_dependencies(
                        exported, archived_dek, "after-rebind", old_endpoint[1]
                    )
                    assert not any("live_kek" in r for r in refs)
            before_pair[disabled][2](disabled=True)
            live_env = new_policy
            convert_parent(retained_store, rebinding)
            with server(wrapper, retained_store, live_env) as source_port:
                assert (
                    source_read(source_port) == expected
                    and source_read(source_port, second) == expected
                )
            print(
                "PASS changed live KEK provider pair in current and retained stores; restored both generations after former authority disable"
            )
            with server(wrapper, source_data, live_env) as source_port:
                assert (
                    source_read(source_port) == expected
                    and source_read(source_port, second) == expected
                )
                endpoints[disabled][2](disabled=True)
                assert (
                    source_read(source_port)[0] == 400
                    and source_read(source_port, second)[0] == 400
                )
            with server(wrapper, source_data, live_env) as source_port:
                assert (
                    source_read(source_port)[0] == 400
                    and source_read(source_port, second)[0] == 400
                )
                status, _ = request(
                    source_port,
                    "POST",
                    f"/api/keys/{archived_kek}/revoke",
                    admin,
                    {"reason": "retired during provider outage"},
                )
                assert status == 200
            assert json.loads(key_file.read_text())["state"] == "Revoked"
            print("PASS operator revoked the migrated KEK during an authority outage")
            print(
                f"PASS live KEK migration and retry, old and rotated records recovered after restart; provider {disabled} disabled, both records denied warm and after restart"
            )
            try:
                recover_backup(key_archive, backup_call)
            except AssertionError as error:
                assert error.args[0][1:] == (503, 200)
            else:
                raise AssertionError("cold KEK restored without both current providers")
            post(read, stored, reader, 503)
            post(v2, body, writer, 503)
            # Confirm the surviving provider still answers the same authorized workload.
            surviving = endpoints[1 - disabled]
            assert check.request(surviving[0], surviving[1], "public-key")
    print(
        f"PASS native dual-provider API: exact records after rotation and cold restore; interrupted batch and concurrent edit verified; legacy writes and downgrade denied; v1/v2 migration verified; stale restored provider {disabled} denied"
    )


if __name__ == "__main__":
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api")
    parser.add_argument("provider")
    parser.add_argument(
        "--capacity",
        type=Path,
        help="save verified HTTP read measurements to a new JSONL file",
    )
    args = parser.parse_args()
    for disabled in [0] if args.capacity else [0, 1]:
        with (
            tempfile.TemporaryDirectory() as base,
            tempfile.TemporaryDirectory(dir="/dev/shm") as witness,
        ):
            run(
                Path(base),
                Path(witness),
                disabled,
                args.api,
                args.provider,
                args.capacity,
            )
